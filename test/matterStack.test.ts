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

const accountRoot = {'Fn::Join': ['', ['arn:', {Ref: 'AWS::Partition'}, ':iam::', {Ref: 'AWS::AccountId'}, ':root']]};

function roleTrust(template: Template): Record<string, unknown> {
  const roles = template.findResources('AWS::IAM::Role');
  return Object.fromEntries(Object.values(roles)
      .filter(role => typeof role.Properties.RoleName === 'string' && role.Properties.RoleName.startsWith('Matter'))
      .map(role => {
        const statements = role.Properties.AssumeRolePolicyDocument.Statement;
        assert.equal(statements.length, 1);
        assert.equal(statements[0].Action, 'sts:AssumeRole');
        assert.equal(statements[0].Effect, 'Allow');
        return [role.Properties.RoleName, statements[0].Principal];
      }));
}

for (const [name, context] of [['new PAA', {generatePaa: '1'}], ['existing PAA', {}]] as const) {
  test(`Matter roles trust the configured principals or the account (${name})`, () => {
    const template = common(new cdk.App({context}), undefined);
    const trustedBy = (parameter: string) =>
        ({AWS: {'Fn::If': [parameter + 'Provided', {Ref: parameter}, accountRoot]}});
    assert.deepEqual(roleTrust(template), {
      MatterManagePAARole: trustedBy('adminPrincipalArn'),
      MatterIssuePAIRole: trustedBy('adminPrincipalArn'),
      MatterAuditorRole: trustedBy('auditorPrincipalArn'),
      MatterIssueDACRole: trustedBy('dacIssuerPrincipalArn'),
    });
    for (const parameter of ['adminPrincipalArn', 'auditorPrincipalArn', 'dacIssuerPrincipalArn']) {
      template.hasParameter(parameter, {Type: 'String', Default: ''});
      template.hasCondition(parameter + 'Provided',
          {'Fn::Not': [{'Fn::Equals': [{Ref: parameter}, '']}]});
      const pattern = new RegExp(template.toJSON().Parameters[parameter].AllowedPattern);
      for (const allowed of ['', 'arn:aws:iam::123456789012:role/MatterAdmin',
                             'arn:aws:iam::123456789012:role/team/path/MatterAdmin',
                             'arn:aws:iam::123456789012:user/alice', 'arn:aws-cn:iam::123456789012:role/Admin']) {
        assert.match(allowed, pattern);
      }
      for (const rejected of ['arn:aws:iam::123456789012:root', '*', '123456789012',
                              'arn:aws:iam::123456789012:group/Admins', 'arn:aws:sts::123456789012:assumed-role/Admin/me']) {
        assert.doesNotMatch(rejected, pattern);
      }
    }
  });
}

test('PAI stacks have no trust parameters', () => {
  const template = common(new cdk.App(), '1');
  for (const parameter of ['adminPrincipalArn', 'auditorPrincipalArn', 'dacIssuerPrincipalArn']) {
    assert.equal(template.toJSON().Parameters[parameter], undefined);
  }
});
