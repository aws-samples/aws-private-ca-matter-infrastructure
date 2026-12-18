/*
 * Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
 * SPDX-License-Identifier: MIT-0
 */

import * as assert from 'node:assert/strict';
import * as cdk from 'aws-cdk-lib';
import {App} from 'aws-cdk-lib';
import {Match, Template} from 'aws-cdk-lib/assertions';
import {MatterStack} from "../lib/matterStacks";

function common(app: App, genPaiCnt: string | undefined) {
  const stack = new MatterStack(app, 'MyTestStack', "", genPaiCnt);
  return Template.fromStack(stack);
}

test('Create PAA', () => {
  // WHEN
  const app = new cdk.App({context: {}});
  app.node.setContext('generatePaa', '');
  const template = common(app, undefined);

  // THEN
  template.resourceCountIs('AWS::ACMPCA::CertificateAuthority', 1);
  template.resourceCountIs('AWS::ACMPCA::Certificate', 1);
  template.resourceCountIs('AWS::ACMPCA::CertificateAuthorityActivation', 1);
});

test('Create single PAI', () => {
  // WHEN
  let app = new cdk.App();

  let template = common(app, '1');

  // THEN
  template.resourceCountIs('AWS::ACMPCA::CertificateAuthority', 1);
  template.resourceCountIs('AWS::ACMPCA::Certificate', 0);
  template.resourceCountIs('AWS::ACMPCA::CertificateAuthorityActivation', 1);
});

test('Create multiple PAI', () => {
  // WHEN
  const app = new cdk.App();
  const template = common(app, '5');

  // THEN
  template.resourceCountIs('AWS::ACMPCA::CertificateAuthority', 5);
  template.resourceCountIs('AWS::ACMPCA::Certificate', 0);
  template.resourceCountIs('AWS::ACMPCA::CertificateAuthorityActivation', 5);
});

test('DAC pipeline retries and dead-letter queue', () => {
  const template = common(new cdk.App(), '1');
  const queues = template.findResources('AWS::SQS::Queue');
  assert.equal(Object.keys(queues).length, 2);
  const [dlqId] = Object.keys(queues).filter(id => queues[id].Properties.RedrivePolicy === undefined);
  const [queueId] = Object.keys(queues).filter(id => queues[id].Properties.RedrivePolicy !== undefined);
  // S3 can only publish to a queue encrypted with a customer managed key.
  const [keyId] = Object.keys(template.findResources('AWS::KMS::Key', {Properties: {EnableKeyRotation: true}}))
      .filter(id => id.startsWith('DacInputS3ToSQSqueueKey'));
  assert.deepEqual(queues[queueId].Properties.KmsMasterKeyId, {'Fn::GetAtt': [keyId, 'Arn']});
  assert.deepEqual(queues[queueId].Properties.RedrivePolicy,
      {deadLetterTargetArn: {'Fn::GetAtt': [dlqId, 'Arn']}, maxReceiveCount: 5});
  assert.equal(queues[queueId].Properties.VisibilityTimeout, 360);
  assert.equal(queues[dlqId].Properties.MessageRetentionPeriod, 1209600);
  template.hasResourceProperties('AWS::Lambda::EventSourceMapping', {
    EventSourceArn: {'Fn::GetAtt': [queueId, 'Arn']},
    BatchSize: 5,
    FunctionResponseTypes: ['ReportBatchItemFailures']
  });
  template.hasResourceProperties('Custom::S3BucketNotifications', {
    NotificationConfiguration: {QueueConfigurations: [Match.objectLike({
      Events: ['s3:ObjectCreated:*'],
      QueueArn: {'Fn::GetAtt': [queueId, 'Arn']}
    })]}
  });
});
