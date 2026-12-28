package sudarshan

# Default-deny policy example for local Enterprise Compose stack.
# Customize rules in your deployment without rebuilding consuming applications.
default allow := false

# Allow authenticated service/business reads for ADMIN and MANAGER roles.
allow if {
    some role in input.principal.roles
    role == "ADMIN"
}

allow if {
    some role in input.principal.roles
    role == "PLATFORM_ADMIN"
    input.action == "admin"
    input.resource.type in {"tenant", "audit"}
}

allow if {
    some role in input.principal.roles
    role == "MANAGER"
    input.action in {"reports", "exportReports", "financeSummary", "readOwnedDocument", "READ"}
}

# Allow group-based finance/export evaluation and document ownership checks.
allow if {
    some grp in input.principal.groups
    startswith(grp, "/FINANCE")
    input.action in {"financeSummary", "exportReports"}
}

allow if {
    input.action == "readOwnedDocument"
    input.resource.id == input.principal.subject
}
