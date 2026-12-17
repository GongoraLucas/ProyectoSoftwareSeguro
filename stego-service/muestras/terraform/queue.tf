resource "aws_sqs_queue" "demo_queue" {
  name                    = "demo-queue"
  sqs_managed_sse_enabled = false
}
