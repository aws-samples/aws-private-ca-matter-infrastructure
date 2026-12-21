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

const DAC_TEMPLATE = 'arn:aws:acm-pca:::template/BlankEndEntityCertificate_CriticalBasicConstraints_APIPassthrough/V*';
const anyRegionCAs = {'Fn::Join': ['', ['arn:', {Ref: 'AWS::Partition'}, ':acm-pca:*:', {Ref: 'AWS::AccountId'}, ':certificate-authority/*']]};

function pcaStatements(template: Template, policyIdPrefix: string): any[] {
  const policies = template.findResources('AWS::IAM::Policy');
  // CDK appends an 8-character hash to the construct ID.
  const ids = Object.keys(policies).filter(id => new RegExp(`^${policyIdPrefix}[0-9A-F]{8}$`).test(id));
  assert.equal(ids.length, 1, `one policy with ID ${policyIdPrefix}`);
  return policies[ids[0]].Properties.PolicyDocument.Statement
      .filter((s: any) => [s.Action].flat().some((a: string) => a.startsWith('acm-pca:')));
}

const dacIssuingStatements = [
  {Action: 'acm-pca:IssueCertificate', Effect: 'Allow', Resource: anyRegionCAs,
   Condition: {StringLike: {'acm-pca:TemplateArn': DAC_TEMPLATE}, StringEquals: {'aws:ResourceTag/matterCAType': 'pai'}}},
  {Action: 'acm-pca:IssueCertificate', Effect: 'Deny', Resource: '*',
   Condition: {StringNotLike: {'acm-pca:TemplateArn': DAC_TEMPLATE}}},
  {Action: ['acm-pca:GetCertificate', 'acm-pca:GetCertificateAuthorityCertificate'], Effect: 'Allow', Resource: anyRegionCAs,
   Condition: {StringEquals: {'aws:ResourceTag/matterCAType': 'pai'}}},
];

test('DAC Lambda can only issue DACs from Matter PAIs', () => {
  const template = common(new cdk.App(), '1');
  assert.deepEqual(pcaStatements(template, 'SqsToDacIssuingLambdaLambdaFunctionServiceRoleDefaultPolicy'), dacIssuingStatements);
});

test('MatterIssueDACRole can only issue DACs from Matter PAIs', () => {
  const template = common(new cdk.App({context: {generatePaa: '1'}}), undefined);
  const statements = pcaStatements(template, 'IssueDACCert');
  assert.deepEqual(statements.slice(0, 3), dacIssuingStatements);
  assert.deepEqual(statements.slice(3), [
    {Action: ['acm-pca:RevokeCertificate', 'acm-pca:DescribeCertificateAuthority'], Effect: 'Allow', Resource: anyRegionCAs,
     Condition: {StringEquals: {'aws:ResourceTag/matterCAType': 'pai'}}},
    {Action: 'acm-pca:ListCertificateAuthorities', Effect: 'Allow', Resource: '*'},
  ]);
});

test('Matter role policies work in any Region and only allow untagged-resource actions where PCA requires it', () => {
  const template = common(new cdk.App({context: {generatePaa: '1'}}), undefined);
  const serialized = JSON.stringify(template.toJSON());
  assert.doesNotMatch(serialized, /aws:RequestedRegion/);
  for (const prefix of ['IssueDACCert', 'IssuePAICert', 'MatterAuditor', 'MatterPAA']) {
    for (const statement of pcaStatements(template, prefix)) {
      if (statement.Resource !== '*') continue;
      const actions = [statement.Action].flat();
      const allowedOnStar = statement.Effect === 'Deny' ||
          actions.every((a: string) => a === 'acm-pca:ListCertificateAuthorities') ||
          (actions.length === 1 && actions[0] === 'acm-pca:CreateCertificateAuthority' &&
           statement.Condition?.StringEquals?.['aws:RequestTag/matterCAType'] === 'pai');
      assert.ok(allowedOnStar, `${prefix}: ${JSON.stringify(statement)}`);
    }
  }
  const tagging = pcaStatements(template, 'IssuePAICert').find(s => s.Action === 'acm-pca:TagCertificateAuthority');
  assert.deepEqual(tagging, {Action: 'acm-pca:TagCertificateAuthority', Effect: 'Allow', Resource: anyRegionCAs,
    Condition: {StringEquals: {'aws:ResourceTag/matterCAType': 'pai', 'aws:RequestTag/matterCAType': 'pai'},
                'ForAllValues:StringEquals': {'aws:TagKeys': ['matterCAType', 'matterPKITag']}}});
});
