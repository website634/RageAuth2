#!/bin/sh
set -eu

DOCKERFILE="${1:-}"
[ -n "$DOCKERFILE" ] && [ -f "$DOCKERFILE" ] || {
    printf 'ERROR: Dockerfile path is required\n' >&2
    exit 1
}

awk '
function reject(message) {
    printf "ERROR: %s at Dockerfile line %d\n", message, NR > "/dev/stderr"
    failed = 1
    exit 1
}
toupper($1) == "FROM" {
    field_index = 2
    while (field_index <= NF && $field_index ~ /^--[A-Za-z0-9_.-]+=/) {
        field_index++
    }
    if (field_index > NF) {
        reject("FROM instruction has no image")
    }
    image = $field_index
    normalized = tolower(image)
    split(normalized, digest_parts, "@sha256:")
    external_is_pinned = 0
    if (length(digest_parts) == 2) {
        if (digest_parts[1] ~ /^[a-z0-9._:\/-]+$/ && length(digest_parts[2]) == 64 && digest_parts[2] ~ /^[0-9a-f]+$/) {
            external_is_pinned = 1
        }
    }
    if (!external_is_pinned && !(normalized in stages)) {
        reject("external base image is not pinned by sha256 digest")
    }
    alias = ""
    for (field = field_index + 1; field <= NF; field++) {
        if (toupper($field) == "AS") {
            if (field == NF || $(field + 1) !~ /^[A-Za-z0-9._-]+$/) {
                reject("stage alias is invalid")
            }
            alias = tolower($(field + 1))
            break
        }
    }
    if (alias != "") {
        stages[alias] = 1
    }
    stage_count++
}
END {
    if (!failed && stage_count == 0) {
        print "ERROR: Dockerfile contains no FROM instruction" > "/dev/stderr"
        exit 1
    }
}
' "$DOCKERFILE"
