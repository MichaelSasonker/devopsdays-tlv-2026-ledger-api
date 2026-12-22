package lab.gate

import rego.v1

# Shared base input: a fully attested DEV build with no findings
good_input := {
	"stage": "DEV",
	"expected_tree": "abc123",
	"evidence": [
		{
			"kind": "build-identity",
			"verified": true,
			"predicate": {"signatureVerified": true, "tree": "abc123"},
		},
		{
			"kind": "unit-test",
			"verified": true,
			"predicate": {"failed": 0},
		},
	],
}

# --- allow ---

test_allow_dev if {
	allow with input as good_input
}

test_allow_staging_with_scan if {
	allow with input as object.union(good_input, {
		"stage": "STAGING",
		"evidence": array.concat(good_input.evidence, [{
			"kind": "security-scan",
			"verified": true,
			"predicate": {"critical": 0, "high": 0},
		}]),
	})
}

# --- build-identity rules ---

test_deny_no_build_identity if {
	"no verified build-identity evidence" in deny with input as object.union(good_input, {"evidence": []})
}

test_deny_signature_not_verified if {
	"build-identity signature not verified" in deny with input as object.union(good_input, {"evidence": [
		{
			"kind": "build-identity",
			"verified": true,
			"predicate": {"signatureVerified": false, "tree": "abc123"},
		},
		good_input.evidence[1],
	]})
}

test_deny_wrong_tree if {
	"build-identity belongs to different content" in deny with input as object.union(good_input, {"evidence": [
		{
			"kind": "build-identity",
			"verified": true,
			"predicate": {"signatureVerified": true, "tree": "different"},
		},
		good_input.evidence[1],
	]})
}

# --- unit-test rules ---

test_deny_no_unit_test if {
	"no verified unit-test evidence" in deny with input as object.union(good_input, {"evidence": [good_input.evidence[0]]})
}

test_deny_unit_test_failures if {
	"unit-test has failures" in deny with input as object.union(good_input, {"evidence": [
		good_input.evidence[0],
		{
			"kind": "unit-test",
			"verified": true,
			"predicate": {"failed": 1},
		},
	]})
}

# --- security-scan rules (STAGING only) ---

test_deny_staging_no_scan if {
	"no verified security-scan evidence" in deny with input as object.union(good_input, {"stage": "STAGING"})
}

test_allow_dev_no_scan if {
	# DEV does not require a scan
	allow with input as good_input
}

test_deny_staging_critical_findings if {
	"security-scan has critical findings" in deny with input as object.union(good_input, {
		"stage": "STAGING",
		"evidence": array.concat(good_input.evidence, [{
			"kind": "security-scan",
			"verified": true,
			"predicate": {"critical": 1, "high": 0},
		}]),
	})
}

# --- release-approval rules (PROD only) ---

prod_base := object.union(good_input, {
	"stage": "PROD",
	"evidence": array.concat(good_input.evidence, [{
		"kind": "security-scan",
		"verified": true,
		"predicate": {"critical": 0, "high": 0},
	}]),
})

test_allow_prod_with_release_manager if {
	allow with input as object.union(prod_base, {"evidence": array.concat(prod_base.evidence, [{
		"kind": "release-approval",
		"verified": true,
		"predicate": {"approver": "Rita", "role": "Release Manager", "ticket": "CHG001"},
	}])})
}

test_deny_prod_no_approval if {
	"no verified release-approval evidence" in deny with input as prod_base
}

test_deny_prod_wrong_role if {
	some reason in deny with input as object.union(prod_base, {"evidence": array.concat(prod_base.evidence, [{
		"kind": "release-approval",
		"verified": true,
		"predicate": {"approver": "Dev", "role": "Developer", "ticket": "CHG002"},
	}])})
	startswith(reason, "no release-approval by a Release Manager")
}
