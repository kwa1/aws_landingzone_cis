output "guardduty_detector_id" {
  value = aws_guardduty_detector.this.id
}
output "config_recorder_name" {
  value = aws_config_configuration_recorder.this.name
}
output "region" {
  value = data.aws_region.current.name
}
