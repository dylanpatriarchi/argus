## Argus — telemetry collectors, re-exported.
##
## `import argus/collectors` gives you the collector interface and every
## shipped implementation. Collectors are the only part of Argus that knows
## what a platform's telemetry looks like; everything they emit is already a
## normalized `Event`.

import ./collector
import ./collectors/[procfs, process, filewatch, procnet, network]

export collector, procfs, process, filewatch, procnet, network
