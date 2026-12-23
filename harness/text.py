"""Làm chữ lạ an toàn để in ra terminal (dùng chung cho console và phần hiện thay đổi)."""
MAX_SHOW = 200

def _escape(char):
    if char.isprintable():
        return char
    code = ord(char)
    if code <= 0xFF:
        return f"\\x{code:02x}"
    if code <= 0xFFFF:
        return f"\\u{code:04x}"
    return f"\\U{code:08x}"

def sanitize(text, limit=MAX_SHOW):
    """Chữ an toàn để in ra terminal: ký tự không in được bị escape, quá dài thì cắt."""
    if not isinstance(text, str):
        return "<non-text>"
    out, used = [], 0
    for i, char in enumerate(text):
        piece = _escape(char)
        if used + len(piece) > limit:
            out.append(f"...[+{len(text) - i}]")
            break
        out.append(piece)
        used += len(piece)
    return "".join(out)
