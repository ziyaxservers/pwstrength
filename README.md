# pwstrength

Estimate password strength by entropy and common patterns.

## Features

- charset entropy scoring with estimated offline crack time
- penalises common passwords/words, keyboard runs, sequences, repeats, years
- single / prompt / bulk-file modes; standard library only

## Usage

```
    python pwstrength.py -p 'hunter2'
    python pwstrength.py            # prompts, hidden input
    python pwstrength.py -f list.txt -j
```

Run `python pwstrength.py -h` for all options.

## Requirements

Python 3.9+ and the standard library only (no third-party packages).

## Scope / ethics

This is a security tool. Only use it against systems you own or are explicitly
authorised to test.

## Credits & license

Reworked from [cadithealth/passwordmeter](https://github.com/cadithealth/passwordmeter) by Cadit Health Inc.,
used under the MIT License. The original license text is kept in `LICENSE`.
This reworked version is a substantial rewrite; significant new code is
Copyright (c) 2026 and released under the same MIT License.
