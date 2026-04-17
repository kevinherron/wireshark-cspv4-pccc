-- cspv4.lua — Wireshark dissector for CSPv4 + PCCC on TCP/2222.
--
-- ---- Installation -------------------------------------------------
-- Drop this file into your Wireshark personal Lua-plugin folder, then
-- restart Wireshark or reload plugins in place with
-- Analyze → Reload Lua Plugins (Ctrl+Shift+L on Linux/Windows,
-- Cmd+Shift+L on macOS). The authoritative path for your install is
-- under Help → About Wireshark → Folders → "Personal Lua Plugins";
-- platform defaults are:
--
--   macOS / Linux : ~/.local/lib/wireshark/plugins/
--   Windows       : %APPDATA%\Wireshark\plugins\
--                   (typically
--                    C:\Users\<you>\AppData\Roaming\Wireshark\plugins\)
--
-- Create the folder if it does not yet exist. Some Wireshark builds
-- expect a version-numbered subfolder (e.g. plugins/4.4/); the
-- "About → Folders" dialog shows the exact form in use on your
-- system. For a site-wide install, drop into the global plugin folder
-- instead:
--
--   Linux   : /usr/lib/wireshark/plugins/
--   macOS   : /Applications/Wireshark.app/Contents/PlugIns/wireshark/
--   Windows : %PROGRAMFILES%\Wireshark\plugins\
--
-- Lua support must be compiled in — it is in every official Wireshark
-- binary; check with `tshark -v | grep -i lua` if unsure.
--
-- CSPv4 (also marketed as "AB/Ethernet" and "AB/TCP") is Allen-Bradley's
-- legacy Ethernet transport for PCCC, spoken by the PLC-5E, SLC-5/05,
-- SoftLogix 5, RSLinx, and gateways such as the Digi One IAP and
-- 1761-NET-ENI. Modern Logix-family controllers (ControlLogix,
-- CompactLogix, MicroLogix 1100/1400) dropped it; they speak CIP-
-- encapsulated PCCC on TCP/44818, which Wireshark's built-in
-- packet-cip.c already handles. Rockwell never published a CSPv4
-- specification, so every implementation — including this one — is
-- reverse-engineered from captures, public vendor notes (Lynn Linse's
-- iatips.com / iatip.blogspot.com writeups, Chipkin's CSP notes),
-- academic forensics (Senthivel/Ahmed/Roussev, DFRWS 2017), and
-- cross-checking against Wireshark's CIP dissector value_strings.
--
-- PCCC ("Programmable Controller Communication Commands") is the
-- application-layer command set — originally the vocabulary of the
-- PLC-2, PLC-3, and PLC-5 families in the late 1970s. A PCCC command
-- ("read N7:0, length 10 bytes") is byte-identical across DF1 serial,
-- CSPv4, and CIP encapsulation; only the envelope differs, which is
-- why gateways like the Digi One IAP can translate between them
-- without understanding PCCC semantics.
--
-- ---- Frame layout -------------------------------------------------
--   [ CSPv4 header 28 B ] [ LSAP 4 B local | 15 B routed ] [ PCCC ]
--
--   CSPv4 header : mode(1) submode(1) data_length(2) conn_id(4)
--                  status(4) context(16).
--                  mode 0x01/0x02 = session register; 0x03/0x04 =
--                  request/reply data exchange; submode 0x07 = PCCC.
--                  conn_id is assigned by the server in the register
--                  reply and echoed on every subsequent frame, giving
--                  a per-connection scope for transaction numbers.
--   LSAP         : local form (4 B: dst, control, src, lsap=0) or
--                  routed form (15 B: lsap=1 + DH+/DH-485 link and
--                  station addresses for destination and source).
--   PCCC         : CMD(1) STS(1) TNSW(2, little-endian)
--                  [ EXT_STS(1) — replies with STS=0x0F ]
--                  [ FNC(1) — requests for CMD ∈ {0x06, 0x07, 0x0F} ]
--                  DATA(…)
--
--   Replies set bit 0x40 on the CMD byte. Each FNC-bearing CMD has
--   its own function-code vocabulary (0x06 = diagnostics/management,
--   0x07 = PLC-2 protected typed legacy, 0x0F = the main "execute"
--   table covering both PLC-5 and SLC commands). The PCCC payload
--   is capped at 244 bytes regardless of transport.
--
-- ---- What this dissector decodes ----------------------------------
--   * Full CSPv4 header and both LSAP forms.
--   * CMD / FNC / STS / EXT_STS / file-type values resolved to
--     human-readable names via ProtoField value_string tables. FNC
--     names dispatch on CMD so 0x06 diagnostics and 0x07 PLC-2
--     commands aren't mislabelled against the 0x0F table.
--   * SLC protected-typed logical read (FNC=0xA2) and write (FNC=0xAA),
--     both in 3-address-field form: SIZE, FILE, F_TYPE, ELEMENT,
--     SUB_ELEMENT — honouring the 0xFF escape for 2-byte extended
--     values. Addresses render canonically as "N7:0-4", "T4:0.ACC",
--     etc., with Timer/Counter/Control sub-element mnemonics
--     (PRE, ACC, LEN, POS). Write payloads are broken out as their
--     own filterable field.
--   * Request / reply correlation by (conn_id, TNS). Reply frames
--     show a clickable "Request in frame N" link, the resolved
--     address, the resolved FNC, and — for reads — one decoded
--     sub-item per element, formatted by file type (int16, float,
--     or status+PRE+ACC tuple for T/C/R). Request frames gain a
--     matching "Response in frame M" link once the reply has been
--     dissected. State is keyed per connection and cleared in
--     p_pccc.init() on file open / reload.
--
--   FNC=0xA2 and 0xAA are the two commands Senthivel et al. (DFRWS
--   2017) identify as the forensic fingerprint of PCCC activity:
--   0xA2 dominates routine data polling; 0xAA is how control logic
--   is physically transferred to the PLC.
--
-- ---- What this dissector does NOT decode --------------------------
--   * PLC-5 typed read / write bodies (FNC=0x67 / 0x68). These use
--     a packed PCCC "system address" different in shape from the
--     SLC 3-addr layout. FNC is named; body is raw; no correlation.
--     A separate parser would be needed for PLC-5E-only captures.
--   * CMD=0x06 / 0x07 request bodies past the FNC byte.
--   * Bare-CIF CMDs (0x01 unprotected read, 0x08 unprotected write).
--     CMD and TNS are named; body is raw.
--   * CIP-encapsulated PCCC on TCP/44818 — use packet-cip.c.
--   * DH+ / DH-485 routing beyond labelling the 15-byte LSAP fields;
--     the exact routed-LSAP layout is reverse-engineered, not spec-
--     sourced.
--
-- ---- Correlation caveats ------------------------------------------
--   * Correlation key is (conn_id, TNS). Two concurrent CSPv4 servers
--     in the same capture with colliding conn_ids could theoretically
--     mix pairings — not seen in practice.
--   * Retransmissions and 16-bit TNS wraparound overwrite the pending
--     entry; the most recent request wins the pairing.
--   * Captures that start mid-session leave early replies uncorrelated.
--   * On the initial sequential pass, a request won't yet show its
--     "Response in frame M" link (the reply hasn't been seen yet);
--     the link appears on every subsequent redisplay.
--
-- ---- History ------------------------------------------------------
--   Originally written by Erik Schweigert in July 2012 and mirrored at
--   scadahacker.com/library/Documents/Software/cspv4.lua. Rewritten in
--   2026 for current Wireshark APIs (ProtoField.bytes without base.HEX,
--   single-assignment p_cspv4.fields, proper locals), with full
--   value_string tables across CMD / FNC / STS / EXT_STS / file types,
--   a correct SLC 3-addr body parser, and request/reply correlation.
--
-- ---- References ---------------------------------------------------
--   Companion write-up with full tables : pccc-research.md (local).
--   Companion offline analyser          : parse_pccc.py (local).
--   Rockwell DF1 Protocol & Command Set Reference, pub. 1770-6.5.16
--     — closest thing to an official PCCC specification.
--   Linse: http://www.iatips.com/pccc_tips.html + iatip.blogspot.com
--   Chipkin: store.chipkin.com/articles/ab-csp-allen-bradley-csp-protocol-notes
--   Senthivel, Ahmed, Roussev — "SCADA Network Forensics of the PCCC
--     Protocol", DFRWS 2017, Digital Investigation 22, pp. S57–S65.
--   Wireshark packet-cip.c — authoritative value_string source for
--     PCCC command/function vocabulary in CIP-encapsulated form.
--   Digital Bond Redpoint cspv4-info.nse — Nmap fingerprinting script
--     for PLC-5/SLC-5/05 on TCP/2222.
--------------------------------------------------------------------

p_cspv4 = Proto("cspv4", "CSPv4")
p_lsap  = Proto("lsap",  "LSAP")
p_pccc  = Proto("pccc",  "PCCC")

-- ------------------ Name tables ---------------

local CSPV4_MODE_VALS = {
    [0x01] = "Request",
    [0x02] = "Response",
}

local CSPV4_SUBMODE_VALS = {
    [0x01] = "Connection",
    [0x07] = "PCCC",
}

local PCCC_CMD_VALS = {
    [0x00] = "Protected Write",
    [0x01] = "Unprotected Read",
    [0x02] = "Protected Bit Write",
    [0x05] = "Unprotected Bit Write",
    [0x06] = "Diagnostic / Management",
    [0x07] = "Protected Write (typed)",
    [0x08] = "Unprotected Write",
    [0x0F] = "Execute Command",
    [0x40] = "Protected Write (reply)",
    [0x41] = "Unprotected Read (reply)",
    [0x42] = "Protected Bit Write (reply)",
    [0x45] = "Unprotected Bit Write (reply)",
    [0x46] = "Diagnostic / Management (reply)",
    [0x47] = "Protected Write typed (reply)",
    [0x48] = "Unprotected Write (reply)",
    [0x4F] = "Execute Command (reply)",
}

local PCCC_STS_VALS = {
    [0x00] = "Success",
    [0x01] = "Illegal command or format",
    [0x02] = "Host has a problem and will not communicate",
    [0x03] = "Remote node host is missing, disconnected, or shut down",
    [0x04] = "Host could not complete function due to hardware fault",
    [0x05] = "Addressing problem or memory protect rungs",
    [0x06] = "Function not allowed due to command protection selection",
    [0x07] = "Processor is in Program mode",
    [0x08] = "Compatibility mode file missing or communication zone problem",
    [0x09] = "Remote node cannot buffer command",
    [0x0A] = "Wait ACK (1775-KA buffer full)",
    [0x0B] = "Remote node problem due to download",
    [0x0C] = "Wait ACK (1775-KA buffer full)",
    [0x0F] = "Extended STS follows",
    [0xF0] = "Remote node error; extended STS follows",
}

local PCCC_EXT_STS_VALS = {
    [0x01] = "A field has an illegal value",
    [0x02] = "Fewer levels specified in address than minimum",
    [0x03] = "More levels specified in address than system supports",
    [0x04] = "Symbol not found",
    [0x05] = "Symbol is of improper format",
    [0x06] = "Address doesn't point to something usable",
    [0x07] = "File is wrong size",
    [0x08] = "Cannot complete request; situation has changed",
    [0x09] = "Data or file is too large",
    [0x0A] = "Transaction size plus word address is too large",
    [0x0B] = "Access denied, improper privilege",
    [0x0C] = "Condition cannot be generated — resource is not available",
    [0x0D] = "Condition already exists — resource is already available",
    [0x0E] = "Command cannot be executed",
    [0x0F] = "Histogram overflow",
    [0x10] = "No access",
    [0x11] = "Illegal data type",
    [0x12] = "Invalid parameter or invalid data",
    [0x13] = "Address reference exists to deleted area",
    [0x14] = "Command execution failure for unknown reason",
    [0x15] = "Data conversion error",
    [0x16] = "Scanner not able to communicate with 1771 rack adapter",
    [0x17] = "Type mismatch",
    [0x18] = "1771 module response was not valid",
    [0x19] = "Duplicated label",
}

-- FNC codes under CMD=0x0F (PLC-5 and SLC vocabularies).
-- Mirrors Wireshark packet-cip.c cip_pccc_fnc_0f_vals.
local PCCC_FNC_0F_VALS = {
    [0x00] = "Word range write",
    [0x01] = "Word range read",
    [0x02] = "Bit write",
    [0x03] = "File write",
    [0x04] = "File read",
    [0x05] = "Download request",
    [0x06] = "Upload",
    [0x07] = "Shutdown",
    [0x08] = "Physical write",
    [0x09] = "Physical read",
    [0x0A] = "Restart request",
    [0x11] = "Get edit resource",
    [0x12] = "Return edit resource",
    [0x17] = "Read bytes physical",
    [0x18] = "Write bytes physical",
    [0x26] = "Read-modify-write",
    [0x29] = "Read section size",
    [0x3A] = "Set CPU mode",
    [0x41] = "Disable forces",
    [0x50] = "Download all request",
    [0x52] = "Download completed",
    [0x53] = "Upload all request",
    [0x55] = "Upload completed",
    [0x57] = "Initialize memory",
    [0x5E] = "Modify PLC-2 compatibility file",
    [0x67] = "Typed write (PLC-5)",
    [0x68] = "Typed read (PLC-5)",
    [0x79] = "Read-modify-write N",
    [0x80] = "Change CPU mode",
    [0x81] = "Open file",
    [0x82] = "Close file",
    [0x88] = "Execute multiple commands",
    [0x8F] = "Apply port configuration",
    [0xA1] = "SLC protected typed logical read (2 addr)",
    [0xA2] = "SLC protected typed logical read (3 addr)",
    [0xA7] = "SLC protected typed file read",
    [0xA9] = "SLC protected typed logical write (2 addr)",
    [0xAA] = "SLC protected typed logical write (3 addr)",
    [0xAB] = "SLC protected typed logical masked-write (3 addr)",
    [0xAF] = "SLC protected typed file write",
}

-- FNC codes under CMD=0x06 (Diagnostic / Management).
local PCCC_FNC_06_VALS = {
    [0x00] = "Echo",
    [0x01] = "Read diagnostic counters",
    [0x02] = "Set variables",
    [0x03] = "Diagnostic status",
    [0x04] = "Set timeout",
    [0x05] = "Set NAKs",
    [0x06] = "Set ENQs",
    [0x07] = "Reset diagnostic counters",
    [0x08] = "Set data table size",
    [0x09] = "Read link parameters",
    [0x0A] = "Set link parameters",
}

-- FNC codes under CMD=0x07 (Protected Write typed, PLC-2 legacy).
local PCCC_FNC_07_VALS = {
    [0x00] = "Set Word Range",
    [0x01] = "Set Bit Range",
}

local FILE_TYPE_VALS = {
    [0x82] = "Status (S)",
    [0x83] = "Binary (B)",
    [0x84] = "Timer (T)",
    [0x85] = "Counter (C)",
    [0x86] = "Control (R)",
    [0x89] = "Integer (N)",
    [0x8A] = "Float (F)",
    [0x8B] = "Output (O)",
    [0x8C] = "Input (I)",
    [0x8D] = "String (ST)",
    [0x8E] = "ASCII (A)",
    [0x8F] = "BCD",
}

local FILE_TYPE_LETTER = {
    [0x82] = "S",  [0x83] = "B",  [0x84] = "T",  [0x85] = "C",  [0x86] = "R",
    [0x89] = "N",  [0x8A] = "F",  [0x8B] = "O",  [0x8C] = "I",
    [0x8D] = "ST", [0x8E] = "A",  [0x8F] = "BCD",
}

-- Bytes per element, by file type (research doc §6.5).
local ELEMENT_SIZE = {
    [0x82] = 2, [0x83] = 2, [0x89] = 2, [0x8B] = 2, [0x8C] = 2, [0x8E] = 2, [0x8F] = 2,
    [0x8A] = 4,
    [0x84] = 6, [0x85] = 6, [0x86] = 6,
    [0x8D] = 84,
}

-- Sub-element mnemonics for Timer (0x84), Counter (0x85), Control (0x86).
local STRUCTURED_SUBELEMENT_NAMES = {
    [0x84] = { [0] = "status", [1] = "PRE", [2] = "ACC" },
    [0x85] = { [0] = "status", [1] = "PRE", [2] = "ACC" },
    [0x86] = { [0] = "status", [1] = "LEN", [2] = "POS" },
}

-- ----------------- CSPv4 Header ------------
local f_mode        = ProtoField.uint8 ("cspv4.mode",        "Mode",        base.HEX, CSPV4_MODE_VALS)
local f_submode     = ProtoField.uint8 ("cspv4.submode",     "Submode",     base.HEX, CSPV4_SUBMODE_VALS)
local f_data_length = ProtoField.uint16("cspv4.data_length", "Data Length", base.HEX)
local f_conn_id     = ProtoField.uint32("cspv4.conn_id",     "Connection ID [slave/server]", base.HEX)
local f_status      = ProtoField.uint32("cspv4.status",      "Status",      base.HEX)
local f_context     = ProtoField.bytes ("cspv4.context",     "Context",     base.NONE)

-- ------------------ LSAP ---------------------
-- Local
local f_dest = ProtoField.uint8("cspv4.dst",  "Destination Byte",          base.HEX)
local f_res5 = ProtoField.uint8("cspv4.res5", "Control Byte",              base.HEX)
local f_src  = ProtoField.uint8("cspv4.src",  "Source Byte [Master Addr]", base.HEX)
local f_lsap = ProtoField.uint8("cspv4.lsap", "LSAP",                      base.HEX)

-- Remote
local f_resX        = ProtoField.uint8 ("cspv4.resX",        "Mystery Byte",                base.HEX)
local f_dst_link    = ProtoField.uint16("cspv4.dst_link",    "Destination Link Address",    base.HEX)
local f_dst_station = ProtoField.uint16("cspv4.dst_station", "Destination Station Address", base.HEX)
local f_resY        = ProtoField.uint8 ("cspv4.resY",        "Mystery Byte 2",              base.HEX)
local f_src_link    = ProtoField.uint16("cspv4.src_link",    "Source Link Address",         base.HEX)
local f_src_station = ProtoField.uint16("cspv4.src_station", "Source Station Address",      base.HEX)
local f_resZ        = ProtoField.uint8 ("cspv4.resZ",        "Mystery Byte 3",              base.HEX)

-- ------------------ PCCC ----------------------
local f_pccc_command = ProtoField.uint8 ("cspv4.pccc_command", "Command Code",       base.HEX, PCCC_CMD_VALS)
local f_pccc_sts     = ProtoField.uint8 ("cspv4.pccc_sts",     "Status Code",        base.HEX, PCCC_STS_VALS)
local f_pccc_tns     = ProtoField.uint16("cspv4.pccc_tns",     "Transaction Number", base.HEX)
local f_pccc_fnc     = ProtoField.uint8 ("cspv4.pccc_fnc",     "Function Code",      base.HEX, PCCC_FNC_0F_VALS)
local f_pccc_fnc_06  = ProtoField.uint8 ("cspv4.pccc_fnc_06",  "Function Code",      base.HEX, PCCC_FNC_06_VALS)
local f_pccc_fnc_07  = ProtoField.uint8 ("cspv4.pccc_fnc_07",  "Function Code",      base.HEX, PCCC_FNC_07_VALS)
local f_pccc_ext_sts = ProtoField.uint8 ("cspv4.pccc_ext_sts", "Extended Status",    base.HEX, PCCC_EXT_STS_VALS)

-- Parsed SLC 3-address-field body (FNC=0xA2/0xAA).
local f_pccc_byte_size   = ProtoField.uint8 ("cspv4.pccc_byte_size",   "Byte Size",   base.DEC)
local f_pccc_file_num    = ProtoField.uint16("cspv4.pccc_file_num",    "File Number", base.DEC)
local f_pccc_file_type   = ProtoField.uint8 ("cspv4.pccc_file_type",   "File Type",   base.HEX, FILE_TYPE_VALS)
local f_pccc_element     = ProtoField.uint16("cspv4.pccc_element",     "Element",     base.DEC)
local f_pccc_sub_element = ProtoField.uint16("cspv4.pccc_sub_element", "Sub-Element", base.DEC)
local f_pccc_addr        = ProtoField.string("cspv4.pccc_addr",        "PCCC Address")

local f_pccc_write_data = ProtoField.bytes("cspv4.pccc_write_data", "Write Data",    base.NONE)
local f_pccc_reply_data = ProtoField.bytes("cspv4.pccc_reply_data", "Reply Data",    base.NONE)
local f_pccc_body       = ProtoField.bytes("cspv4.pccc_body",       "Function Body", base.NONE)

-- Correlation (generated) fields.
local f_pccc_request_in    = ProtoField.framenum("cspv4.pccc_request_in",
                                  "Request in frame",  base.NONE, frametype.REQUEST)
local f_pccc_response_in   = ProtoField.framenum("cspv4.pccc_response_in",
                                  "Response in frame", base.NONE, frametype.RESPONSE)
local f_pccc_resolved_addr = ProtoField.string ("cspv4.pccc_resolved_addr",
                                  "Resolved Address")
local f_pccc_resolved_fnc  = ProtoField.uint8  ("cspv4.pccc_resolved_fnc",
                                  "Resolved Function Code", base.HEX, PCCC_FNC_0F_VALS)
local f_pccc_element_value = ProtoField.string ("cspv4.pccc_element_value",
                                  "Element")

p_cspv4.fields = {
    f_mode, f_submode, f_data_length, f_conn_id, f_status, f_context,
    f_dest, f_res5, f_src, f_lsap,
    f_resX, f_dst_link, f_dst_station, f_resY, f_src_link, f_src_station, f_resZ,
    f_pccc_command, f_pccc_sts, f_pccc_tns,
    f_pccc_fnc, f_pccc_fnc_06, f_pccc_fnc_07, f_pccc_ext_sts,
    f_pccc_byte_size, f_pccc_file_num, f_pccc_file_type,
    f_pccc_element, f_pccc_sub_element, f_pccc_addr,
    f_pccc_write_data, f_pccc_reply_data, f_pccc_body,
    f_pccc_request_in, f_pccc_response_in,
    f_pccc_resolved_addr, f_pccc_resolved_fnc, f_pccc_element_value,
}

local subtree
local lsap_tree
local pccc_tree

-- Correlation state. Cleared in p_pccc.init() on file reload.
--
-- pccc_pending[conn_key] = request snapshot awaiting a reply.
--   Keyed by "<conn_id_hex>:<tns_hex>" since TNS is scoped per CSPv4
--   connection. If a new request collides with an unmatched pending
--   entry, the newer one overwrites (last write wins).
--
-- pccc_frame_cache[pinfo.number] = per-frame resolved correlation.
--   Reply frames store the matching request snapshot (.frame, .fnc,
--   .addr_str, .file_type, ...). Request frames store only the back-
--   reference (.reply_frame) — populated when the reply is dissected.
local pccc_pending = {}
local pccc_frame_cache = {}

local function build_cspv4_header(buf)
    subtree:add(f_mode,        buf(0, 1))
    subtree:add(f_submode,     buf(1, 1))
    subtree:add(f_data_length, buf(2, 2))
    subtree:add(f_conn_id,     buf(4, 4))
    subtree:add(f_status,      buf(8, 4))
    subtree:add(f_context,     buf(12, 16))
end

local function build_lsap_remote(buf, tree)
    tree:add(f_resX,        buf(32, 1))
    tree:add(f_dst_link,    buf(33, 2))
    tree:add(f_dst_station, buf(35, 2))
    tree:add(f_resY,        buf(37, 1))
    tree:add(f_src_link,    buf(38, 2))
    tree:add(f_src_station, buf(40, 2))
    tree:add(f_resZ,        buf(42, 1))
end

local function build_lsap(buf, root)
    lsap_tree = root:add(p_lsap, buf(28))
    lsap_tree:add(f_dest, buf(28, 1))
    lsap_tree:add(f_res5, buf(29, 1))
    lsap_tree:add(f_src,  buf(30, 1))

    local lsap_val = buf(31, 1):uint()
    local item = lsap_tree:add(f_lsap, buf(31, 1))
    if lsap_val == 0 then
        item:append_text(" (Local Form)")
    elseif lsap_val == 1 then
        item:append_text(" (Remote Form)")
        build_lsap_remote(buf, lsap_tree)
    end
end

-- Read an addressing field that is either one byte (0x00–0xFE) or a 0xFF
-- escape followed by a 2-byte little-endian extended value. Adds the
-- parsed field to `tree` and returns (value, bytes_consumed), or nil if
-- the buffer is too short.
local function add_ext_addr(tree, buf, pos, field)
    if pos + 1 > buf:len() then return nil end
    local b = buf(pos, 1):uint()
    if b == 0xFF then
        if pos + 3 > buf:len() then return nil end
        local v = buf(pos + 1, 2):le_uint()
        tree:add(field, buf(pos, 3), v)
        return v, 3
    end
    tree:add(field, buf(pos, 1))
    return b, 1
end

-- Parse the body of an SLC protected typed 3-address-field command
-- (FNC=0xA2 read request, FNC=0xAA write request). `start_pos` is the
-- offset of the SIZE byte (immediately after the FNC byte). Returns a
-- table of parsed fields on success, or nil on truncation:
--   { addr_str, addr_tag, file_type, file_num, element, sub_element,
--     byte_size, count }
local function parse_a2_aa_body(tree, buf, start_pos, is_write)
    local pos = start_pos
    if pos + 1 > buf:len() then return nil end

    local size = buf(pos, 1):uint()
    tree:add(f_pccc_byte_size, buf(pos, 1))
    pos = pos + 1

    local file_num, used = add_ext_addr(tree, buf, pos, f_pccc_file_num)
    if file_num == nil then return nil end
    pos = pos + used

    if pos + 1 > buf:len() then return nil end
    local file_type = buf(pos, 1):uint()
    tree:add(f_pccc_file_type, buf(pos, 1))
    pos = pos + 1

    local element
    element, used = add_ext_addr(tree, buf, pos, f_pccc_element)
    if element == nil then return nil end
    pos = pos + used

    local sub_element
    sub_element, used = add_ext_addr(tree, buf, pos, f_pccc_sub_element)
    if sub_element == nil then return nil end
    pos = pos + used

    local letter = FILE_TYPE_LETTER[file_type] or string.format("?0x%02x", file_type)
    local per = ELEMENT_SIZE[file_type] or 2
    local count = math.floor(size / per)
    if count < 1 then count = 1 end

    local addr
    if count <= 1 then
        addr = string.format("%s%d:%d", letter, file_num, element)
    else
        addr = string.format("%s%d:%d-%d", letter, file_num, element, element + count - 1)
    end
    if sub_element > 0 then
        local mnemonics = STRUCTURED_SUBELEMENT_NAMES[file_type]
        if mnemonics and mnemonics[sub_element] then
            addr = addr .. "." .. mnemonics[sub_element]
        else
            addr = addr .. string.format(".sub%d", sub_element)
        end
    end

    tree:add(f_pccc_addr, buf(start_pos, pos - start_pos), addr)

    if is_write and pos < buf:len() then
        tree:add(f_pccc_write_data, buf(pos, buf:len() - pos))
    end

    return {
        addr_str    = addr,
        addr_tag    = addr .. ", " .. size .. " bytes",
        file_type   = file_type,
        file_num    = file_num,
        element     = element,
        sub_element = sub_element,
        byte_size   = size,
        count       = count,
    }
end

-- Render a single element's bytes as a human-readable value string.
-- `per` is the per-element byte width actually used in the reply (may
-- be 2 for sub-element reads of Timer / Counter / Control).
local function format_element_value(elem_range, file_type, per)
    if per == 2 then
        local u = elem_range:le_uint()
        local s = elem_range:le_int()
        return string.format("%d (0x%04x)", s, u)
    end
    if file_type == 0x8A and per == 4 then
        return string.format("%g", elem_range:le_float())
    end
    if (file_type == 0x84 or file_type == 0x85 or file_type == 0x86) and per == 6 then
        local w0 = elem_range(0, 2):le_uint()
        local w1 = elem_range(2, 2):le_uint()
        local w2 = elem_range(4, 2):le_uint()
        local names = STRUCTURED_SUBELEMENT_NAMES[file_type] or {}
        return string.format("status=0x%04x %s=%d %s=%d",
            w0, names[1] or "w1", w1, names[2] or "w2", w2)
    end
    return tostring(elem_range:bytes())
end

-- Decode a FNC=0xA2 read reply's payload into one sub-tree entry per
-- element, using the request snapshot in `req`. `pos` is the offset of
-- the first data byte (past CMD/STS/TNS and any EXT_STS).
local function decode_reply_elements(tree, buf, pos, req)
    local base_per = ELEMENT_SIZE[req.file_type] or 2
    local per = base_per

    -- T / C / R with a non-zero sub_element selects a single 2-byte word
    -- out of each structured element; the reply contains 2 bytes per
    -- selected word, not 6.
    if (req.file_type == 0x84 or req.file_type == 0x85 or req.file_type == 0x86)
       and req.sub_element > 0 then
        per = 2
    end

    local letter = FILE_TYPE_LETTER[req.file_type] or "?"
    local available = buf:len() - pos
    if available < per then return end
    local count = math.min(req.count or 1, math.floor(available / per))
    if count <= 0 then return end

    local sub_name
    if per == 2 and (req.file_type == 0x84 or req.file_type == 0x85 or req.file_type == 0x86) then
        local mnemonics = STRUCTURED_SUBELEMENT_NAMES[req.file_type]
        sub_name = mnemonics and mnemonics[req.sub_element]
    end

    for i = 0, count - 1 do
        local elem_pos = pos + i * per
        if elem_pos + per > buf:len() then break end
        local elem_range = buf(elem_pos, per)
        local addr
        if sub_name then
            addr = string.format("%s%d:%d.%s", letter, req.file_num, req.element + i, sub_name)
        else
            addr = string.format("%s%d:%d", letter, req.file_num, req.element + i)
        end
        local value = format_element_value(elem_range, req.file_type, per)
        tree:add(f_pccc_element_value, elem_range, addr .. " = " .. value)
            :set_generated(true)
    end
end

local function build_pccc(buf, pkt, root, conn_id)
    -- Only CSPv4 submode 0x07 carries PCCC.
    if buf(1, 1):uint() ~= 7 then return end

    -- LSAP is 4 bytes (local form) or 15 bytes (remote form). The byte at
    -- offset 31 is 0 for local, 1 for remote; remote form pushes PCCC
    -- down by 11 bytes.
    local offset = 0
    if buf(31, 1):uint() == 1 then offset = 11 end

    local pccc_start = 32 + offset
    if pccc_start + 4 > buf:len() then return end

    pccc_tree = root:add(p_pccc, buf(pccc_start))

    local cmd = buf(pccc_start, 1):uint()
    local sts = buf(pccc_start + 1, 1):uint()
    pccc_tree:add   (f_pccc_command, buf(pccc_start,     1))
    pccc_tree:add   (f_pccc_sts,     buf(pccc_start + 1, 1))
    pccc_tree:add_le(f_pccc_tns,     buf(pccc_start + 2, 2))

    local is_reply = cmd >= 0x40 and cmd <= 0x7F
    local base_cmd = is_reply and (cmd - 0x40) or cmd
    local pos = pccc_start + 4

    local cmd_name = PCCC_CMD_VALS[cmd] or string.format("CMD 0x%02x", cmd)
    local tns_val  = buf(pccc_start + 2, 2):le_uint()
    local summary  = string.format("%s, TNS=0x%04x", cmd_name, tns_val)
    local conn_key = string.format("%x:%x", conn_id, tns_val)

    if is_reply then
        if sts == 0x0F and pos < buf:len() then
            pccc_tree:add(f_pccc_ext_sts, buf(pos, 1))
            pos = pos + 1
        end
        local data_start = pos

        -- First-pass-only: match reply back to a pending request and
        -- snapshot the request info into the per-frame cache.
        if not pkt.visited then
            local req = pccc_pending[conn_key]
            if req then
                pccc_frame_cache[pkt.number] = req
                local req_entry = pccc_frame_cache[req.frame] or {}
                req_entry.reply_frame = pkt.number
                pccc_frame_cache[req.frame] = req_entry
                pccc_pending[conn_key] = nil
            end
        end

        -- Every-pass display of the correlated info. A cache entry that
        -- represents a reply's request snapshot has .frame set; a cache
        -- entry that just back-references a reply has .reply_frame but
        -- no .frame.
        local req = pccc_frame_cache[pkt.number]
        if req and req.frame then
            pccc_tree:add(f_pccc_request_in,    req.frame):set_generated(true)
            pccc_tree:add(f_pccc_resolved_fnc,  req.fnc):set_generated(true)
            pccc_tree:add(f_pccc_resolved_addr, req.addr_str):set_generated(true)
            summary = summary .. " [→ " .. req.addr_str .. "]"
            if req.fnc == 0xA2 and sts == 0 then
                decode_reply_elements(pccc_tree, buf, data_start, req)
            end
        end

        if data_start < buf:len() then
            pccc_tree:add(f_pccc_reply_data, buf(data_start, buf:len() - data_start))
            summary = summary .. string.format(", %d data bytes", buf:len() - data_start)
        end
        pccc_tree:append_text(" — " .. summary)
        return
    end

    -- Requests: FNC byte exists for CMD ∈ {0x06, 0x07, 0x0F}. Each
    -- CMD has its own FNC vocabulary, so dispatch the right ProtoField
    -- (and the right name table for the summary).
    if (base_cmd == 0x06 or base_cmd == 0x07 or base_cmd == 0x0F)
       and pos < buf:len() then
        local fnc = buf(pos, 1):uint()
        local fnc_vals
        if base_cmd == 0x0F then
            pccc_tree:add(f_pccc_fnc, buf(pos, 1))
            fnc_vals = PCCC_FNC_0F_VALS
        elseif base_cmd == 0x06 then
            pccc_tree:add(f_pccc_fnc_06, buf(pos, 1))
            fnc_vals = PCCC_FNC_06_VALS
        else
            pccc_tree:add(f_pccc_fnc_07, buf(pos, 1))
            fnc_vals = PCCC_FNC_07_VALS
        end
        pos = pos + 1

        local fnc_name = fnc_vals[fnc] or string.format("FNC=0x%02x", fnc)
        summary = summary .. ", " .. fnc_name

        if base_cmd == 0x0F and (fnc == 0xA2 or fnc == 0xAA) then
            local parsed = parse_a2_aa_body(pccc_tree, buf, pos, fnc == 0xAA)
            if parsed then
                summary = summary .. " [" .. parsed.addr_tag .. "]"
                if not pkt.visited then
                    pccc_pending[conn_key] = {
                        frame       = pkt.number,
                        fnc         = fnc,
                        addr_str    = parsed.addr_str,
                        file_type   = parsed.file_type,
                        file_num    = parsed.file_num,
                        element     = parsed.element,
                        sub_element = parsed.sub_element,
                        byte_size   = parsed.byte_size,
                        count       = parsed.count,
                    }
                end
            end
        elseif pos < buf:len() then
            pccc_tree:add(f_pccc_body, buf(pos, buf:len() - pos))
        end
    elseif pos < buf:len() then
        pccc_tree:add(f_pccc_body, buf(pos, buf:len() - pos))
    end

    -- Request side of the correlation: if a reply has already back-
    -- stamped a reply_frame, surface it here.
    local entry = pccc_frame_cache[pkt.number]
    if entry and entry.reply_frame then
        pccc_tree:add(f_pccc_response_in, entry.reply_frame):set_generated(true)
    end

    pccc_tree:append_text(" — " .. summary)
end

function p_cspv4.dissector(buf, pkt, root)
    if buf:len() == 0 then return end

    pkt.cols.protocol = p_cspv4.name

    subtree = root:add(p_cspv4, buf(0))

    build_cspv4_header(buf)
    build_lsap(buf, root)

    local conn_id = 0
    if buf:len() >= 8 then conn_id = buf(4, 4):uint() end
    build_pccc(buf, pkt, root, conn_id)

    subtree:set_text("CSPv4, CSPv4 Header Information")

    if f_debug then
        subtree:add(f_debug, buf:len())
    end
end

function p_cspv4.init()
end

-- Proto:init runs once per file open / close / reload. Clear the
-- correlation tables so a second capture doesn't inherit state from
-- the first.
function p_pccc.init()
    pccc_pending = {}
    pccc_frame_cache = {}
end

-- register a chained dissector for port 2222
local tcp_dissector_table = DissectorTable.get("tcp.port")
local dissector = tcp_dissector_table:get_dissector(2222)
  -- you can call dissector from function p_cspv4.dissector above
  -- so that the previous dissector gets called
tcp_dissector_table:add(2222, p_cspv4)
