# wireshark-cspv4-pccc

A Wireshark Lua dissector for CSPv4 and PCCC on TCP/2222.

CSPv4 — also marketed as "AB/Ethernet" and "AB/TCP" — is Allen-Bradley's
legacy Ethernet transport for PCCC. It's spoken by the PLC-5E, SLC-5/05,
SoftLogix 5, RSLinx, and gateways such as the Digi One IAP and
1761-NET-ENI. Modern Logix-family controllers (ControlLogix, CompactLogix,
MicroLogix 1100/1400) dropped it in favour of CIP-encapsulated PCCC on
TCP/44818, which Wireshark's built-in `packet-cip.c` already handles.

Rockwell never published a CSPv4 specification, so this dissector — like
every other implementation — is reverse-engineered from captures, public
vendor notes, and cross-checking against Wireshark's CIP dissector.

## What it decodes

- Full CSPv4 header and both LSAP forms (4-byte local, 15-byte routed).
- CMD / FNC / STS / EXT_STS / file-type values resolved to human-readable
  names. FNC names dispatch on CMD, so `0x06` diagnostics and `0x07` PLC-2
  legacy commands aren't mislabelled against the `0x0F` table.
- SLC protected-typed logical read (FNC=0xA2) and write (FNC=0xAA) in
  3-address-field form, with canonical addresses like `N7:0-4`, `T4:0.ACC`,
  and Timer/Counter/Control sub-element mnemonics (PRE, ACC, LEN, POS).
- Request/reply correlation by `(conn_id, TNS)`. Reply frames get a
  clickable "Request in frame N" link, the resolved address, and — for
  reads — one decoded sub-item per element formatted by file type
  (int16, float, or status+PRE+ACC tuple for T/C/R).

## What it does not decode

- PLC-5 typed read / write bodies (FNC=0x67 / 0x68). FNC is named, body
  is raw, no correlation. A separate parser would be needed for PLC-5E-only
  captures.
- `CMD=0x06` / `0x07` request bodies past the FNC byte.
- Bare-CIF CMDs (`0x01` unprotected read, `0x08` unprotected write) —
  CMD and TNS are named, body is raw.
- CIP-encapsulated PCCC on TCP/44818 — use Wireshark's built-in CIP
  dissector instead.
- DH+ / DH-485 routing beyond labelling the 15-byte LSAP fields.

## Installation

Drop `cspv4.lua` into your Wireshark personal Lua-plugin folder, then
restart Wireshark or reload plugins in place with
Analyze → Reload Lua Plugins (Ctrl+Shift+L on Linux/Windows,
Cmd+Shift+L on macOS). The authoritative path for your install is shown
under Help → About Wireshark → Folders → "Personal Lua Plugins"; platform
defaults are:

- macOS / Linux: `~/.local/lib/wireshark/plugins/`
- Windows: `%APPDATA%\Wireshark\plugins\` (typically
  `C:\Users\<you>\AppData\Roaming\Wireshark\plugins\`)

Create the folder if it does not yet exist. Some Wireshark builds expect
a version-numbered subfolder (e.g. `plugins/4.4/`); the About → Folders
dialog shows the exact form in use. For a site-wide install, drop into
the global plugin folder instead:

- Linux: `/usr/lib/wireshark/plugins/`
- macOS: `/Applications/Wireshark.app/Contents/PlugIns/wireshark/`
- Windows: `%PROGRAMFILES%\Wireshark\plugins\`

Lua support must be compiled in — it is in every official Wireshark
binary; check with `tshark -v | grep -i lua` if unsure.

## History

Originally written by Erik Schweigert in July 2012 and mirrored at
`scadahacker.com/library/Documents/Software/cspv4.lua`. Rewritten in
2026 for current Wireshark APIs, with full value_string tables across
CMD / FNC / STS / EXT_STS / file types, a correct SLC 3-addr body
parser, and request/reply correlation.

## References

- Rockwell DF1 Protocol & Command Set Reference, pub. 1770-6.5.16 —
  the closest thing to an official PCCC specification.
- Lynn Linse's PCCC tips: <http://www.iatips.com/pccc_tips.html> and
  <https://iatip.blogspot.com>
- Chipkin CSP notes:
  <https://store.chipkin.com/articles/ab-csp-allen-bradley-csp-protocol-notes>
- Senthivel, Ahmed, Roussev — "SCADA Network Forensics of the PCCC
  Protocol", DFRWS 2017, Digital Investigation 22, pp. S57–S65.
- Wireshark `packet-cip.c` — authoritative value_string source for PCCC
  command/function vocabulary in CIP-encapsulated form.
- Digital Bond Redpoint `cspv4-info.nse` — Nmap fingerprinting script
  for PLC-5/SLC-5/05 on TCP/2222.
