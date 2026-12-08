import sys
from harness.auditlog import AuditLogError, verify

USAGE = "usage: python -m harness verify <log>"

def main(argv):
    if len(argv) != 2 or argv[0] != "verify":
        print(USAGE, file=sys.stderr)
        return 2
    try:
        count = verify(argv[1])
    except AuditLogError as exc:
        # Chỉ in mã lỗi và vị trí, không chép nội dung dòng log.
        print(exc, file=sys.stderr)
        return 1
    except OSError:
        print("error: cannot read the log file", file=sys.stderr)
        return 2
    print(f"ok: {count} entries, chain intact")
    return 0

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
