## Argus — alert sinks, re-exported.
##
## `import argus/sinks` gives you the sink interface and every shipped
## implementation.

import ./sink
import ./sinks/[console, jsonl, memory]

export sink, console, jsonl, memory
