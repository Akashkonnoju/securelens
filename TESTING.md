# Verification

- Node.js built-in test runner: 10 passing rule-engine tests.
- Python unittest: 5 passing collector tests using mocked connections.
- Both JavaScript files passed Node syntax checks.
- Live HTTPS collection from StudentHub could not be verified in this environment because DNS resolution failed.
- Browser smoke test is provided in `tests/browser-smoke.js`. Local Chromium could not start because the executable is unavailable in the editing environment.

To run the optional browser smoke test on your computer, install Node.js and run `npm install --no-save playwright` followed by `npx playwright install chromium` (these are only development test tools). Start `python -m http.server 8765 --bind 127.0.0.1` from the project directory, then run `node tests/browser-smoke.js` in a second terminal.

The sample responses and automated tests are not evidence that any real website is secure.
