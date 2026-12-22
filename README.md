# SublimeEncodingUtils (Sublime Text 3 package)

A Sublime Text 3 package I built for converting, hashing, escaping, and fixing mangled encodings on selected text right inside the editor.

- ROT13 cipher
- MD5, SHA256, and SHA512 hashes
- Password strength estimation and Shannon character entropy
- Unicode to hexadecimal conversion (and back)
- Unix timestamp to datetime conversion (and back)
- HTML entities, XML entities, and Numeric Code References (NCR), both ways
- Base64, Morse code, and URL encoding/decoding
- JSON, regex, and SQL escaping/unescaping
- Repairing text opened with the wrong encoding (ÄïêéìÞ ÅëëçíéêÜ -> Δοκιμή Ελληνικά)
- Hexadecimal and decimal conversion

## Adding the repo to Sublime Text

In Package Control, hit <kbd>ctrl</kbd>+<kbd>shift</kbd>+<kbd>p</kbd> (Windows/Linux) or <kbd>cmd</kbd>+<kbd>shift</kbd>+<kbd>p</kbd> (macOS), run `Add Repository`, and paste:

```text
https://github.com/CodedK/SublimeEncodingUtils
```

## Installation

Open the command palette with <kbd>ctrl</kbd>+<kbd>shift</kbd>+<kbd>p</kbd>, pick `Install Package`, and install `EncodingUtils`.

## Commands

- `base64_encode`: Encode selection into Base64
- `base64_decode`: Decode selection from Base64
- `check_ord`: Return the ordinal of a character
- `dec_hex`: Convert decimal to hexadecimal
- `dencr`: Convert Numeric Code Reference to characters
- `entropy`: Compute Shannon entropy
- `escape_like`: Escape SQL `LIKE` metacharacters
- `escape_regex`: Escape regular expression metacharacters
- `fix_wrong_encoding`: Repair wrongly encoded characters
- `generate_uuid`: Generate an RFC-compliant UUID
- `hex_dec`: Convert hexadecimal to decimal
- `hex_unicode`: Convert hexadecimal representation to its Unicode character
- `html_deentitize`: Convert HTML entities to characters
- `html_entitize`: Convert characters to HTML entities
- `json_escape`: Escape a string and wrap it in quotes for JSON
- `json_unescape`: Unescape a JSON string (include the surrounding quotes)
- `md5_encode`: Return the MD5 hash of the selected string
- `morse_me`: Encode an ASCII string to Morse code
- `panos_ncr`: Convert characters to Numeric Code References (NCR)
- `panos_rot`: Encode a string with the ROT13 cipher
- `safe_html_deentitize`: Convert HTML entities to characters while preserving reserved HTML characters
- `safe_html_entitize`: Convert characters to HTML entities while preserving reserved HTML characters
- `sha256_encode`: Return the SHA256 hash of the selected string
- `sha512_encode`: Return the SHA512 hash of the selected string
- `strength`: Estimate password strength from Shannon entropy over the character set used
- `string_encode_paste`: Read from the clipboard and convert to the chosen encoding
- `unicode_hex`: Convert Unicode characters to hexadecimal representation
- `unixstamp`: Convert Unix timestamps to datetime strings and vice versa
- `url_decode`: Decode URL-escaped characters
- `url_encode`: Escape special URL characters (`urllib.quote`). Setting `old_school` to `true` (default) encodes spaces as `+` instead of `%20`.
- `xml_deentitize`: Convert XML entities to characters
- `xml_entitize`: Convert characters to XML entities

## Fixing garbled text

Run `fix_wrong_encoding` and pick the file's real encoding (for example `iso-8859-7`) to turn garbled text like `ÄïêéìÞ ÅëëçíéêÜ` back into `Δοκιμή Ελληνικά`:

![Select encoding menu](https://github.com/CodedK/SublimeEncodingUtils/blob/master/assets/sl_menu.png)

## How to trigger commands

- Right-click menu under `EncodingUtils`
- Top menu under `Edit -> EncodingUtils`
- Shortcuts defined in `Default (Windows).sublime-keymap` and `Default (OSX).sublime-keymap`

Written by Panos Kalatzantonakis. MIT License ([LICENSE](LICENSE)).
