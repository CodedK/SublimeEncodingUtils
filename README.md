# SublimeEncodingUtils (`Sublime Text 3 Package`)

A Sublime Text 3 package for converting, hashing, escaping, and repairing selected text directly in the editor.

- Calculate **cipher**: `ROT13`
- Calculate **hash**: `MD5`, `SHA256`, `SHA512`
- Calculate **password strength** and character **Shannon entropy**
- Convert **Unicode** characters to hexadecimal representation and vice versa
- Convert **Unix timestamps** to datetime strings and vice versa
- Convert characters to **HTML entities**, **XML entities**, and **Numeric Code References** (`NCR`) and vice versa
- Encode and decode `Base64`, `Morse`, and `URL Encoding`
- Escape and unescape **JSON**, **Regular Expression**, and **SQL** strings
- Fix text opened with the **wrong encoding** (ÄïêéìÞ ÅëëçíéêÜ -> Δοκιμή Ελληνικά)
- Convert between hexadecimal and decimal

## Add repository to Sublime Text

To add the repository through Package Control, press <kbd>ctrl</kbd>+<kbd>shift</kbd>+<kbd>p</kbd> (Windows/Linux) or <kbd>cmd</kbd>+<kbd>shift</kbd>+<kbd>p</kbd> (macOS). Run `Add Repository` and enter:

```text
https://github.com/CodedK/SublimeEncodingUtils
```

## Installation

Using Package Control, press <kbd>ctrl</kbd>+<kbd>shift</kbd>+<kbd>p</kbd>, select `Install Package`, and search for `EncodingUtils`.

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
- `strength`: Estimate password strength using Shannon entropy for the character set used
- `string_encode_paste`: Read from the clipboard and convert to the chosen encoding
- `unicode_hex`: Convert Unicode characters to hexadecimal representation
- `unixstamp`: Convert Unix timestamps to datetime strings and vice versa
- `url_decode`: Decode URL-escaped characters
- `url_encode`: Escape special URL characters (`urllib.quote`). Setting `old_school` to `true` (default) encodes spaces as `+` instead of `%20`.
- `xml_deentitize`: Convert XML entities to characters
- `xml_entitize`: Convert characters to XML entities

## Fixing garbled text

Use `fix_wrong_encoding` and choose the file's original encoding (for example `iso-8859-7`) to convert garbled text such as **ÄïêéìÞ ÅëëçíéêÜ** back to **Δοκιμή Ελληνικά**:

![Select encoding menu](https://github.com/CodedK/SublimeEncodingUtils/blob/master/assets/sl_menu.png)

## Usage

Access commands from:

- The right-click menu under `EncodingUtils`
- The top menu under `Edit -> EncodingUtils`
- Keyboard shortcuts in `Default (Windows).sublime-keymap` and `Default (OSX).sublime-keymap`

By Panos Kalatzantonakis. Licensed under the [MIT License](LICENSE).
