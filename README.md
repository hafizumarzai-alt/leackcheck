# leakcheck

A small, modular, defensive toolkit in Go that checks your own passwords, emails and domains against public breach data. One binary for Windows, Linux and macOS.

## Privacy first

Passwords never leave your machine. Only the first five characters of a SHA-1 hash are sent, using the k-anonymity method of the Pwned Passwords API.

## Modules

| Module | What it does |
| --- | --- |
| password | checks one password, typed hidden |
| csv | checks a password manager export for leaked and reused passwords |
| domain | lists subdomains from public certificate logs |
| email | lists known breaches, needs a HIBP_API_KEY |

## Install

    go install github.com/hafiz-umar-zia-alt/leakcheck@latest

## Use

    leakcheck list
    leakcheck password
    leakcheck csv export.csv
    leakcheck domain example.com
    HIBP_API_KEY=yourkey leakcheck email me@example.com

## Add your own module

Write a type with four methods: Name, Description, ArgHelp and Run. Register it in init and it appears in leakcheck list.

## Scope

Defensive use only. Run it on accounts, domains and files you own or are authorised to test.
