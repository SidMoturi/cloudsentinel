# Proof-of-concept policy, hand-written to show what the compiler will generate.
#
# This is NOT how we'll author policies long-term. The whole point of Week 6 is
# that you write friendly YAML and the compiler produces Rego like this for you.
# But seeing the target output first makes the compiler far easier to understand.
#
# Rego 1.0+ syntax: rules use `if`, and partial set rules use `contains`.

package cloudsentinel.s3_public_access

# The snapshot is passed as input. input.resources is the flat list of resources
# every collector produced. We want the buckets that fail the public-access check.

# `violations contains ...` builds a SET of violation objects, one per failing
# resource. `some resource in input.resources` iterates the list. The `if` block
# is the condition: all statements inside must hold for a violation to be added.

violations contains violation if {
	some resource in input.resources
	resource.resource_type == "aws.s3.bucket"
	not fully_blocked(resource)

	violation := {
		"resource_id": resource.resource_id,
		"policy_id": "S3.1",
		"severity": "high",
	}
}

# A bucket is fully blocked only if the public_access_block config exists AND all
# four block settings are true. Anything else counts as a violation.
fully_blocked(resource) if {
	pab := resource.configuration.public_access_block
	pab.BlockPublicAcls == true
	pab.BlockPublicPolicy == true
	pab.IgnorePublicAcls == true
	pab.RestrictPublicBuckets == true
}
