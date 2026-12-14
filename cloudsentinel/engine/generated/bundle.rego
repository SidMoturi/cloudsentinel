package cloudsentinel.findings

# --- S3.1: S3 bucket should block all public access ---
violations contains v if {
	some resource in input.resources
	resource.resource_type == "aws.s3.bucket"
	p_s3_1_h1(resource)
	v := {"resource_id": resource.resource_id, "policy_id": "S3.1", "severity": "high"}
}
p_s3_1_h1(resource) if {
	resource.configuration.public_access_block == null
}
p_s3_1_h1(resource) if {
	resource.configuration.public_access_block.BlockPublicAcls != true
}
p_s3_1_h1(resource) if {
	resource.configuration.public_access_block.BlockPublicPolicy != true
}
p_s3_1_h1(resource) if {
	resource.configuration.public_access_block.IgnorePublicAcls != true
}
p_s3_1_h1(resource) if {
	resource.configuration.public_access_block.RestrictPublicBuckets != true
}

