/*
 * Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
 * SPDX-License-Identifier: MIT-0
 */

import * as assert from 'node:assert/strict';
import * as cdk from 'aws-cdk-lib';
import {App} from 'aws-cdk-lib';
import {Template} from 'aws-cdk-lib/assertions';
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

// Renders a CloudFormation string expression as text, with references as ${Name}.
function flatten(value: any): string {
  if (typeof value === 'string') return value;
  if (value?.Ref) return '${' + value.Ref + '}';
  if (value?.['Fn::Join']?.[0] === '') return value['Fn::Join'][1].map(flatten).join('');
  throw new Error('unexpected expression ' + JSON.stringify(value));
}
const logGroupArn = (name: string) => 'arn:${AWS::Partition}:logs:${AWS::Region}:${AWS::AccountId}:log-group:' + name;
const encryptionContextArn = (statement: any) => {
  assert.deepEqual(Object.keys(statement.Condition), ['ArnEquals']);
  assert.deepEqual(Object.keys(statement.Condition.ArnEquals), ['kms:EncryptionContext:aws:logs:arn']);
  return flatten(statement.Condition.ArnEquals['kms:EncryptionContext:aws:logs:arn']);
};

function logGroupKeyStatement(template: Template, keyId: string): any {
  const key = template.toJSON().Resources[keyId];
  assert.equal(key.DeletionPolicy, 'RetainExceptOnCreate', `${keyId} is deleted if its stack's creation rolls back`);
  assert.equal(key.UpdateReplacePolicy, 'Retain');
  const statements = key.Properties.KeyPolicy.Statement.filter((s: any) => s.Principal?.Service);
  assert.equal(statements.length, 1);
  return statements[0];
}

test('Audit log group is encrypted with a key only CloudWatch Logs can use for it', () => {
  for (const [context, genPaiCnt] of [[{generatePaa: '1'}, undefined], [{}, '1']] as const) {
    const template = common(new cdk.App({context}), genPaiCnt);
    const keyId = Object.keys(template.findResources('AWS::KMS::Key')).find(id => id.startsWith('MatterAuditLogGroupKey'))!;
    template.hasResourceProperties('AWS::Logs::LogGroup', {LogGroupName: 'MatterAudit', KmsKeyId: {'Fn::GetAtt': [keyId, 'Arn']}});
    const statement = logGroupKeyStatement(template, keyId);
    assert.deepEqual(statement.Principal, {Service: {'Fn::Join': ['', ['logs.', {Ref: 'AWS::Region'}, '.', {Ref: 'AWS::URLSuffix'}]]}});
    // CloudWatch Logs sends "arn:...:log-group:NAME" as the encryption context, without ":*".
    assert.equal(encryptionContextArn(statement), logGroupArn('MatterAudit'));
  }
});

test('DAC Lambda logs to its own encrypted log group', () => {
  const template = common(new cdk.App(), '1');
  const name = '/aws/lambda/MyTestStack-DacIssuingLambda';
  const keyId = Object.keys(template.findResources('AWS::KMS::Key')).find(id => id.startsWith('DacIssuingLambdaLogGroupKey'))!;
  const [logGroupId] = Object.keys(template.findResources('AWS::Logs::LogGroup', {Properties: {LogGroupName: name}}));
  template.hasResourceProperties('AWS::Logs::LogGroup', {LogGroupName: name, KmsKeyId: {'Fn::GetAtt': [keyId, 'Arn']}, RetentionInDays: 60});
  template.hasResourceProperties('AWS::Lambda::Function', {Handler: 'com.sample.Handler', LoggingConfig: {LogGroup: {Ref: logGroupId}}});
  assert.equal(encryptionContextArn(logGroupKeyStatement(template, keyId)), logGroupArn(name));
  template.resourceCountIs('Custom::LogRetention', 0);
});

test('Audit and CRL buckets send access logs to a private access-log bucket', () => {
  for (const [context, genPaiCnt] of [[{generatePaa: '1'}, undefined], [{}, '1']] as const) {
    const template = common(new cdk.App({context}), genPaiCnt);
    const [accessLogs] = Object.keys(template.findResources('AWS::S3::Bucket')).filter(id => id.startsWith('MatterAccessLogs'));
    const buckets = template.findResources('AWS::S3::Bucket');
    assert.equal(buckets[accessLogs].Properties.LoggingConfiguration, undefined);
    assert.deepEqual(buckets[accessLogs].Properties.PublicAccessBlockConfiguration,
        {BlockPublicAcls: true, BlockPublicPolicy: true, IgnorePublicAcls: true, RestrictPublicBuckets: true});
    assert.deepEqual(buckets[accessLogs].Properties.OwnershipControls, {Rules: [{ObjectOwnership: 'BucketOwnerEnforced'}]});
    const logged = Object.fromEntries(Object.entries(buckets)
        .filter(([, b]: any) => b.Properties.LoggingConfiguration?.DestinationBucketName?.Ref === accessLogs)
        .map(([id, b]: any) => [id.replace(/[0-9A-F]{8}$/, ''), b.Properties.LoggingConfiguration.LogFilePrefix]));
    assert.deepEqual(logged, {matterpkiauditlogs: 'audit/', [genPaiCnt ? 'mattercrlpaibucket' : 'mattercrlpaabucket']: 'crl/'});
    const audit = Object.entries(buckets).find(([id]) => id.startsWith('matterpkiauditlogs'))![1] as any;
    assert.deepEqual(audit.Properties.PublicAccessBlockConfiguration,
        {BlockPublicAcls: true, BlockPublicPolicy: true, IgnorePublicAcls: true, RestrictPublicBuckets: true});
  }
});

test('Only CloudTrail trails in this account can use the audit bucket key, and the backup vault is unchanged', () => {
  const template = common(new cdk.App({context: {generatePaa: '1'}}), undefined);
  const key = template.toJSON().Resources[Object.keys(template.findResources('AWS::KMS::Key')).find(id => id.startsWith('MatterPKIAuditLogsKMSKey'))!];
  const trail = key.Properties.KeyPolicy.Statement.filter((s: any) => s.Principal?.Service === 'cloudtrail.amazonaws.com');
  assert.deepEqual(trail.map((s: any) => [s.Action, s.Condition]), [
    ['kms:GenerateDataKey*', {StringEquals: {'aws:SourceAccount': {Ref: 'AWS::AccountId'}},
      StringLike: {'kms:EncryptionContext:aws:cloudtrail:arn':
          {'Fn::Join': ['', ['arn:', {Ref: 'AWS::Partition'}, ':cloudtrail:*:', {Ref: 'AWS::AccountId'}, ':trail/*']]}}}],
    ['kms:DescribeKey', {StringEquals: {'aws:SourceAccount': {Ref: 'AWS::AccountId'}}}],
  ]);
  // EncryptionKeyArn can only change by replacing the vault, which has a fixed name and holds recovery points.
  for (const vault of Object.values(template.findResources('AWS::Backup::BackupVault'))) {
    assert.equal((vault as any).Properties.EncryptionKeyArn, undefined);
  }
});
