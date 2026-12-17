# EnterXSS Fuzzer

A lightweight Streamlit-based XSS testing interface for authorized web application assessments. It helps researchers submit controlled test inputs and inspect whether supplied values are reflected in HTTP responses.

> **Authorization required:** Use only on applications you own or have explicit permission to test. Confirm host, path, account, and rate-limit scope before sending requests.

## Features

- Streamlit web interface for entering target URLs and reviewing results.
- Parameter-oriented XSS reflection testing.
- Multiple input and reflection contexts for manual follow-up.
- Response inspection and result presentation for triage.
- Python implementation with dependencies listed in `requirements_xss.txt`.

The scanner is a testing aid, not a proof of exploitability. A reflected value may be safely encoded or appear in a non-executable context.

## Requirements

- Python 3.9 or newer (recommended).
- Dependencies from `requirements_xss.txt`.

## Installation

```bash
git clone https://github.com/zwanski2019/xss_hunter.py.git
cd xss_hunter.py
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements_xss.txt
```

## Run

```bash
streamlit run xss_hunter.py
```

Streamlit prints a local URL in the terminal. Open it in your browser and use a dedicated test application or an explicitly in-scope target.

## Responsible testing and result interpretation

- Test only authorized hosts and paths; do not test real users or accounts without explicit permission.
- Use dedicated test accounts and harmless markers.
- Keep request volume conservative and stop if the application becomes unstable.
- Treat reflection as a lead. Manually verify the browser execution context, encoding, and impact before reporting.
- Expect false positives and false negatives; a clean result does not establish that an application is secure.
- Do not run blind callback checks unless the engagement explicitly permits them and you control the collaborator endpoint.

## Privacy

Requests, cookies, response fragments, and callback identifiers may contain sensitive data. Use dedicated accounts, redact logs before sharing, and never commit API keys, cookies, or private engagement data.

## Contributing

Issues and pull requests are welcome. Include Python and browser versions, a minimal local fixture, sanitized reproduction steps, and expected versus actual behavior. Keep tests deterministic and avoid public reports containing third-party data.

## Project discovery

Suggested GitHub topics: xss, web-security, fuzzing, bug-bounty, streamlit, python

Please review the [MIT license](LICENSE) before reuse or redistribution.
