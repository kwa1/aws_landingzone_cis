output "tfstate_bucket_name"      { value = module.bootstrap.tfstate_bucket_name }
output "tfstate_kms_key_id"       { value = module.bootstrap.tfstate_kms_key_id }
output "dynamodb_lock_table_name" { value = module.bootstrap.dynamodb_lock_table_name }
output "backend_config_snippet"   { value = module.bootstrap.backend_config_snippet }
