package lab.gate

import rego.v1

default allow := false

allow if count(deny) == 0

ev(kind) := [e |
	some e in input.evidence
	e.kind == kind
	e.verified == true
]

deny contains "no verified build-identity evidence" if {
	count(ev("build-identity")) == 0
}

deny contains "build-identity signature not verified" if {
	some e in ev("build-identity")
	e.predicate.signatureVerified == false
}

deny contains "build-identity belongs to different content" if {
	some e in ev("build-identity")
	e.predicate.tree != input.expected_tree
}

deny contains "no verified unit-test evidence" if {
	count(ev("unit-test")) == 0
}

deny contains "unit-test has failures" if {
	some e in ev("unit-test")
	e.predicate.failed > 0
}

deny contains "no verified security-scan evidence" if {
	input.stage == "STAGING"
	count(ev("security-scan")) == 0
}

deny contains "security-scan has critical findings" if {
	input.stage == "STAGING"
	some e in ev("security-scan")
	e.predicate.critical > 0
}
