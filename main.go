package main

import (
	"bufio"
	"crypto/sha1"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"
)

// ---------- framework core ----------

type Severity string

const (
	Info   Severity = "info"
	Low    Severity = "low"
	Medium Severity = "medium"
	High   Severity = "high"
)

type Finding struct {
	Title    string
	Detail   string
	Severity Severity
}

// Module is the one interface every check implements.
// To add a check: write a type with these four methods and call Register in init.
type Module interface {
	Name() string
	Description() string
	ArgHelp() string
	Run(target string) ([]Finding, error)
}

var registry = map[string]Module{}

func Register(m Module) {
	if _, dup := registry[m.Name()]; dup {
		panic("duplicate module: " + m.Name())
	}
	registry[m.Name()] = m
}

func listModules() []Module {
	out := make([]Module, 0, len(registry))
	for _, m := range registry {
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name() < out[j].Name() })
	return out
}

func printFindings(fs []Finding) {
	if len(fs) == 0 {
		fmt.Println("no findings")
		return
	}
	for _, f := range fs {
		fmt.Printf("[%s] %s\n", f.Severity, f.Title)
		if f.Detail != "" {
			fmt.Printf("    %s\n", f.Detail)
		}
	}
}

// ---------- shared helpers ----------

var client = &http.Client{Timeout: 15 * time.Second}

// pwnedCount returns how often a password appears in known breaches.
// Only the first 5 hex characters of its SHA-1 hash leave the machine.
func pwnedCount(password string) (int, error) {
	sum := sha1.Sum([]byte(password))
	hash := strings.ToUpper(hex.EncodeToString(sum[:]))
	prefix, suffix := hash[:5], hash[5:]
	req, err := http.NewRequest("GET", "https://api.pwnedpasswords.com/range/"+prefix, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Add-Padding", "true")
	req.Header.Set("User-Agent", "leakcheck")
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return 0, fmt.Errorf("api returned status %d", resp.StatusCode)
	}
	sc := bufio.NewScanner(resp.Body)
	for sc.Scan() {
		parts := strings.SplitN(strings.TrimSpace(sc.Text()), ":", 2)
		if len(parts) == 2 && parts[0] == suffix {
			n, _ := strconv.Atoi(parts[1])
			return n, nil
		}
	}
	return 0, sc.Err()
}

// ---------- module: password ----------

type passwordMod struct{}

func (passwordMod) Name() string        { return "password" }
func (passwordMod) Description() string { return "check one password against known breaches" }
func (passwordMod) ArgHelp() string     { return "leave empty, you will be asked privately" }

func (passwordMod) Run(target string) ([]Finding, error) {
	pw := target
	if pw == "" {
		fmt.Fprint(os.Stderr, "Password: ")
		b, err := term.ReadPassword(int(syscall.Stdin))
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return nil, err
		}
		pw = string(b)
	}
	n, err := pwnedCount(pw)
	if err != nil {
		return nil, err
	}
	if n > 0 {
		return []Finding{{
			Title:    "password found in breaches",
			Detail:   fmt.Sprintf("seen %d times, change it everywhere it is used", n),
			Severity: High,
		}}, nil
	}
	return []Finding{{Title: "password not found in known breaches", Severity: Info}}, nil
}

// ---------- module: csv ----------

type csvMod struct{}

func (csvMod) Name() string { return "csv" }
func (csvMod) Description() string {
	return "check a password manager export for leaked and reused passwords"
}
func (csvMod) ArgHelp() string { return "path to the exported CSV file" }

func (csvMod) Run(path string) ([]Finding, error) {
	if path == "" {
		return nil, fmt.Errorf("give the path to a CSV file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	rows, err := csv.NewReader(f).ReadAll()
	if err != nil {
		return nil, err
	}
	if len(rows) < 2 {
		return nil, fmt.Errorf("file has no data rows")
	}
	col := map[string]int{}
	for i, h := range rows[0] {
		col[strings.ToLower(strings.TrimSpace(h))] = i
	}
	pw, ok := col["password"]
	if !ok {
		return nil, fmt.Errorf("no password column found")
	}
	label := -1
	for _, k := range []string{"name", "url", "username"} {
		if i, ok := col[k]; ok {
			label = i
			break
		}
	}
	seen := map[string]int{}
	for _, r := range rows[1:] {
		if pw < len(r) && r[pw] != "" {
			seen[r[pw]]++
		}
	}
	var out []Finding
	for _, r := range rows[1:] {
		if pw >= len(r) || r[pw] == "" {
			continue
		}
		name := "row"
		if label >= 0 && label < len(r) {
			name = r[label]
		}
		n, err := pwnedCount(r[pw])
		if err != nil {
			out = append(out, Finding{Title: name, Detail: err.Error(), Severity: Low})
			continue
		}
		if n > 0 {
			out = append(out, Finding{
				Title:    name + ": leaked password",
				Detail:   fmt.Sprintf("seen %d times in breaches", n),
				Severity: High,
			})
		}
		if seen[r[pw]] > 1 {
			out = append(out, Finding{
				Title:    name + ": reused password",
				Detail:   fmt.Sprintf("same password on %d accounts", seen[r[pw]]),
				Severity: Medium,
			})
		}
		time.Sleep(200 * time.Millisecond)
	}
	return out, nil
}

// ---------- module: domain ----------

type domainMod struct{}

func (domainMod) Name() string        { return "domain" }
func (domainMod) Description() string { return "list subdomains seen in public certificate logs" }
func (domainMod) ArgHelp() string     { return "a domain you own, like example.com" }

type crtEntry struct {
	NameValue string `json:"name_value"`
}

func (domainMod) Run(d string) ([]Finding, error) {
	if d == "" {
		return nil, fmt.Errorf("give a domain")
	}
	resp, err := client.Get("https://crt.sh/?output=json&q=" + url.QueryEscape("%."+d))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("crt.sh returned status %d", resp.StatusCode)
	}
	var entries []crtEntry
	if err := json.NewDecoder(resp.Body).Decode(&entries); err != nil {
		return nil, err
	}
	set := map[string]bool{}
	for _, e := range entries {
		for _, n := range strings.Split(e.NameValue, "\n") {
			n = strings.ToLower(strings.TrimSpace(n))
			if n != "" && !strings.HasPrefix(n, "*") {
				set[n] = true
			}
		}
	}
	names := make([]string, 0, len(set))
	for n := range set {
		names = append(names, n)
	}
	sort.Strings(names)
	out := []Finding{{
		Title:    fmt.Sprintf("%d hostnames found for %s", len(names), d),
		Detail:   "review each one, remove any you no longer use",
		Severity: Info,
	}}
	for _, n := range names {
		out = append(out, Finding{Title: n, Severity: Info})
	}
	return out, nil
}

// ---------- module: email ----------

type emailMod struct{}

func (emailMod) Name() string { return "email" }
func (emailMod) Description() string {
	return "list known breaches for an address (needs HIBP_API_KEY)"
}
func (emailMod) ArgHelp() string { return "an email address you own" }

type breach struct {
	Name        string   `json:"Name"`
	BreachDate  string   `json:"BreachDate"`
	DataClasses []string `json:"DataClasses"`
}

func (emailMod) Run(addr string) ([]Finding, error) {
	key := os.Getenv("HIBP_API_KEY")
	if key == "" {
		return nil, fmt.Errorf("set the HIBP_API_KEY environment variable first")
	}
	if addr == "" {
		return nil, fmt.Errorf("give an email address")
	}
	req, err := http.NewRequest("GET",
		"https://haveibeenpwned.com/api/v3/breachedaccount/"+url.PathEscape(addr)+"?truncateResponse=false", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("hibp-api-key", key)
	req.Header.Set("User-Agent", "leakcheck")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == 404 {
		return []Finding{{Title: "no known breaches for " + addr, Severity: Info}}, nil
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("api returned status %d", resp.StatusCode)
	}
	var list []breach
	if err := json.NewDecoder(resp.Body).Decode(&list); err != nil {
		return nil, err
	}
	var out []Finding
	for _, b := range list {
		sev := Medium
		for _, c := range b.DataClasses {
			if strings.EqualFold(c, "Passwords") {
				sev = High
			}
		}
		out = append(out, Finding{
			Title:    fmt.Sprintf("%s (%s)", b.Name, b.BreachDate),
			Detail:   "exposed: " + strings.Join(b.DataClasses, ", "),
			Severity: sev,
		})
	}
	return out, nil
}

// ---------- main ----------

func init() {
	Register(passwordMod{})
	Register(csvMod{})
	Register(domainMod{})
	Register(emailMod{})
}

func main() {
	if len(os.Args) < 2 || os.Args[1] == "list" {
		fmt.Println("Modules:")
		for _, m := range listModules() {
			fmt.Printf("  %-10s %s (target: %s)\n", m.Name(), m.Description(), m.ArgHelp())
		}
		fmt.Println("\nUsage: leakcheck MODULE TARGET")
		return
	}
	m, ok := registry[os.Args[1]]
	if !ok {
		fmt.Fprintln(os.Stderr, "unknown module:", os.Args[1])
		os.Exit(1)
	}
	target := ""
	if len(os.Args) > 2 {
		target = os.Args[2]
	}
	findings, err := m.Run(target)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
	printFindings(findings)
}
