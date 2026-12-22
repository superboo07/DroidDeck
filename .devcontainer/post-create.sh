#!/usr/bin/env bash
# Runs once, after the container is created. Idempotent and never destructive:
# nothing that already exists is replaced.
set -euo pipefail

cd "$(dirname "$0")/.."

# The tree is a bind mount from the host, so git sees an owner that is not the
# user running it.
git config --global --add safe.directory "$PWD" || true

bash .devcontainer/enable-plugins.sh

# The Gradle daemon exits when idle: it, the Kotlin daemon and lint at 4 GB each ran
# a 16 GB host out of memory. Kotlin keeps 4 GB, as 3 GB starved a full compile (half
# its time collecting garbage), and gets 8 GB on a host with 24 GB or more: the compile
# of a cancelled build stays in the daemon, and beside another one it fills 4 GB. A
# full daemon exits rather than collect garbage without end. Compiling Kotlin in-process instead would save the JVM
# but compiles the module from scratch. Kotlin keeps its incremental caches in memory
# and writes them only when a compile succeeds: a failed one otherwise makes the next
# compile start over.
props=/root/.gradle/gradle.properties
mkdir -p /root/.gradle
touch "$props"
heap=4g
[ "$(awk '/^MemTotal:/ { print int($2 / 1048576) }' /proc/meminfo)" -ge 24 ] && heap=8g
kotlin="kotlin.daemon.jvmargs=-Xmx$heap -XX:+UseParallelGC -XX:GCTimeLimit=60 -XX:GCHeapFreeLimit=10 -XX:+ExitOnOutOfMemoryError"
# what this script wrote before; a value of your own stays
sed -i "s/^kotlin\.daemon\.jvmargs=-Xmx4g\$/$kotlin/" "$props"
for setting in "$kotlin" org.gradle.daemon.idletimeout=600000 \
	kotlin.compiler.keepIncrementalCompilationCachesInMemory=true; do
	grep -q "^${setting%%=*}=" "$props" || printf '%s\n' "$setting" >> "$props"
done

# The host's git user.name / user.email (nothing else), if initialize.sh found
# them. Only fills in what is not set yet.
bash .devcontainer/apply-git-identity.sh

# Everything to tell you -- a missing input, git identity, signing key, the
# commands -- is in welcome.sh, which checks the state as it is *now* and runs
# again in every terminal and before claude.sh starts Claude. Output from this
# script only reaches the creation log, which nobody sees twice.
bash .devcontainer/welcome.sh || true
