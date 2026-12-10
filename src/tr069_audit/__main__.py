"""支持 `PYTHONPATH=src python3 -m tr069_audit` 直接调用。"""

import sys

from tr069_audit.cli import main

if __name__ == "__main__":
    sys.exit(main())
