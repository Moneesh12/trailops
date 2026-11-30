# A1 command guide (run in AWS CloudShell as `me-admin`) — NOT yet executed

Run these **one step at a time** in **AWS CloudShell** (the `>_` icon in the console's top bar, region `us-east-1`). CloudShell is already
signed in as you, so no access keys are needed. After each step compare the output with "You should see". Stop and ask if anything differs.
Everything is named `trailops-*` so it is easy to find and delete (see "Teardown" in `aws-setup.md`). Nothing here touches production data.

## Step 0 — variables (run again if CloudShell restarts)
```bash
export AWS_REGION=us-east-1
export AWS_DEFAULT_REGION=us-east-1
export ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text)
export TRAIL_BUCKET=trailops-logs-$ACCOUNT_ID
export RULES_BUCKET=trailops-rules-$ACCOUNT_ID
echo "$ACCOUNT_ID $AWS_REGION"
```
You should see: your 12-digit account id and `us-east-1`. (The docs say `trailops-rules`; bucket names must be globally unique, so we add the account id.)

## Step 1 — S3 bucket for CloudTrail logs
```bash
aws s3api create-bucket --bucket $TRAIL_BUCKET
aws s3api put-public-access-block --bucket $TRAIL_BUCKET --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
cat > trail-policy.json <<POL
{"Version":"2012-10-17","Statement":[
 {"Sid":"AclCheck","Effect":"Allow","Principal":{"Service":"cloudtrail.amazonaws.com"},"Action":"s3:GetBucketAcl","Resource":"arn:aws:s3:::$TRAIL_BUCKET","Condition":{"StringEquals":{"aws:SourceArn":"arn:aws:cloudtrail:$AWS_REGION:$ACCOUNT_ID:trail/trailops-trail"}}},
 {"Sid":"Write","Effect":"Allow","Principal":{"Service":"cloudtrail.amazonaws.com"},"Action":"s3:PutObject","Resource":"arn:aws:s3:::$TRAIL_BUCKET/AWSLogs/$ACCOUNT_ID/*","Condition":{"StringEquals":{"s3:x-amz-acl":"bucket-owner-full-control","aws:SourceArn":"arn:aws:cloudtrail:$AWS_REGION:$ACCOUNT_ID:trail/trailops-trail"}}}
]}
POL
aws s3api put-bucket-policy --bucket $TRAIL_BUCKET --policy file://trail-policy.json
aws s3api put-bucket-lifecycle-configuration --bucket $TRAIL_BUCKET --lifecycle-configuration '{"Rules":[{"ID":"expire-30d","Status":"Enabled","Filter":{"Prefix":""},"Expiration":{"Days":30}}]}'
```
You should see: no errors (these commands print nothing on success). Block-public-access and default encryption (SSE-S3) are on by default for new buckets.

## Step 2 — the trail (multi-region, log file validation)
```bash
aws cloudtrail create-trail --name trailops-trail --s3-bucket-name $TRAIL_BUCKET --is-multi-region-trail --enable-log-file-validation --tags-list Key=project,Value=trailops
aws cloudtrail start-logging --name trailops-trail
aws cloudtrail get-trail-status --name trailops-trail --query IsLogging
```
You should see: `true`. Logs appear in S3 after roughly 5–15 minutes.

## Step 3 — SQS queue for S3 notifications + DLQ
```bash
DLQ_URL=$(aws sqs create-queue --queue-name trailops-s3-events-dlq --query QueueUrl --output text)
DLQ_ARN=$(aws sqs get-queue-attributes --queue-url $DLQ_URL --attribute-names QueueArn --query Attributes.QueueArn --output text)
jq -n --arg arn "$DLQ_ARN" '{RedrivePolicy: ({deadLetterTargetArn:$arn,maxReceiveCount:"3"}|tostring), VisibilityTimeout:"120"}' > q-attrs.json
Q_URL=$(aws sqs create-queue --queue-name trailops-s3-events --attributes file://q-attrs.json --query QueueUrl --output text)
Q_ARN=$(aws sqs get-queue-attributes --queue-url $Q_URL --attribute-names QueueArn --query Attributes.QueueArn --output text)
jq -n --arg arn "$Q_ARN" --arg b "arn:aws:s3:::$TRAIL_BUCKET" --arg acc "$ACCOUNT_ID" '{Policy: ({Version:"2012-10-17",Statement:[{Effect:"Allow",Principal:{Service:"s3.amazonaws.com"},Action:"sqs:SendMessage",Resource:$arn,Condition:{ArnLike:{"aws:SourceArn":$b},StringEquals:{"aws:SourceAccount":$acc}}}]}|tostring)}' > q-policy.json
aws sqs set-queue-attributes --queue-url $Q_URL --attributes file://q-policy.json
echo $Q_ARN
```
You should see: an ARN ending in `:trailops-s3-events`.

## Step 4 — S3 sends "object created" events to that queue
```bash
jq -n --arg arn "$Q_ARN" '{QueueConfigurations:[{QueueArn:$arn,Events:["s3:ObjectCreated:*"],Filter:{Key:{FilterRules:[{Name:"prefix",Value:"AWSLogs/"}]}}}]}' > notif.json
aws s3api put-bucket-notification-configuration --bucket $TRAIL_BUCKET --notification-configuration file://notif.json
```
You should see: no output. (If you get "Unable to validate the destination", re-check the queue policy from step 3.)

## Step 5 — DynamoDB tables (on-demand, TTL on `expires_at`)
```bash
aws dynamodb create-table --table-name trailops-dedupe --attribute-definitions AttributeName=event_id,AttributeType=S --key-schema AttributeName=event_id,KeyType=HASH --billing-mode PAY_PER_REQUEST
aws dynamodb create-table --table-name trailops-chains --attribute-definitions AttributeName=principal_arn,AttributeType=S AttributeName=sort_key,AttributeType=S --key-schema AttributeName=principal_arn,KeyType=HASH AttributeName=sort_key,KeyType=RANGE --billing-mode PAY_PER_REQUEST
aws dynamodb wait table-exists --table-name trailops-dedupe
aws dynamodb wait table-exists --table-name trailops-chains
aws dynamodb update-time-to-live --table-name trailops-dedupe --time-to-live-specification Enabled=true,AttributeName=expires_at
aws dynamodb update-time-to-live --table-name trailops-chains --time-to-live-specification Enabled=true,AttributeName=expires_at
```
You should see: two table descriptions, then two TTL confirmations (`"AttributeName": "expires_at"`).

## Step 6 — SNS email alerts
```bash
TOPIC_ARN=$(aws sns create-topic --name trailops-alerts --query TopicArn --output text)
aws sns subscribe --topic-arn $TOPIC_ARN --protocol email --notification-endpoint YOUR_EMAIL_HERE
```
Replace `YOUR_EMAIL_HERE`, run it, then **open the confirmation email from AWS and click Confirm**. (This is your own address; do not paste it into chat.)

## Step 7 — incidents queue + DLQ
```bash
IDLQ_URL=$(aws sqs create-queue --queue-name trailops-incidents-dlq --query QueueUrl --output text)
IDLQ_ARN=$(aws sqs get-queue-attributes --queue-url $IDLQ_URL --attribute-names QueueArn --query Attributes.QueueArn --output text)
jq -n --arg arn "$IDLQ_ARN" '{RedrivePolicy: ({deadLetterTargetArn:$arn,maxReceiveCount:"3"}|tostring)}' > iq-attrs.json
aws sqs create-queue --queue-name trailops-incidents --attributes file://iq-attrs.json
```
You should see: a `QueueUrl` for `trailops-incidents`.

## Step 8 — rules bucket (versioned)
```bash
aws s3api create-bucket --bucket $RULES_BUCKET
aws s3api put-public-access-block --bucket $RULES_BUCKET --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
aws s3api put-bucket-versioning --bucket $RULES_BUCKET --versioning-configuration Status=Enabled
```

## Step 9 — the lab IAM user (tagged, with NO permissions)
```bash
aws iam create-user --user-name trailops-lab-user --tags Key=trailops-lab,Value=true
aws iam list-user-tags --user-name trailops-lab-user
```
You should see: the tag `trailops-lab` = `true`. Do **not** create an access key yet and attach no policy: a leaked key must be harmless.
Later, add the name to `remediation.allowed_users` in `trailops.yaml`.

## Not yet (later, with me)
DLQ alarms, Lambda role + function (A2), app identity policy, key creation for the lab user.
Send me each step's output (account ids are fine to mask) and I will check it before you continue.
