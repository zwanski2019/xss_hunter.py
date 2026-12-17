EnterXSS Fuzzer – Automated Cross-Site Scripting Detection

A lightweight, intelligent XSS fuzzer that automates payload injection and detects reflections (including blind XSS) in web applications. Built for bug bounty hunters and penetration testers who need to test beyond basic alert(1) payloads.

## Responsible use and interpretation

Use this fuzzer only on applications you own or are explicitly authorized to assess. Confirm scope, test accounts, and rate limits first. Do not test real users, submit destructive inputs, or run blind callbacks without approval from the program owner.

A reflected payload is only a lead. Confirm whether input reaches an executable browser context, whether the behavior is reproducible, and whether modern browser protections affect the result. False positives and false negatives are possible. Do not treat a scanner result as a confirmed vulnerability without manual validation.

## Privacy

Requests, cookies, response fragments, and blind-XSS identifiers can contain sensitive information. Use dedicated test accounts, redact logs before sharing, and never commit credentials or live target data.

## Contributing

Please include a local test fixture, browser/Python versions, sanitized reproduction steps, and expected versus actual behavior. Keep tests deterministic and avoid public reports containing third-party data.

## Project discovery

Suggested GitHub topics: xss, web-security, fuzzing, bug-bounty, streamlit, python

For issues, include a minimal reproduction, relevant version information, and sanitized evidence. Please read the license before reuse or redistribution.
