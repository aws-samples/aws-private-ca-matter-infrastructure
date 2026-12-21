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

test('CRL buckets are private and served only through CloudFront', () => {
  for (const [context, genPaiCnt, bucketPrefix] of [[{generatePaa: '1'}, undefined, 'mattercrlpaabucket'], [{}, '1', 'mattercrlpaibucket']] as const) {
    const template = common(new cdk.App({context}), genPaiCnt);
    const resources = template.toJSON().Resources;
    const bucketId = Object.keys(template.findResources('AWS::S3::Bucket')).find(id => id.startsWith(bucketPrefix))!;
    assert.deepEqual(resources[bucketId].Properties.PublicAccessBlockConfiguration,
        {BlockPublicAcls: true, BlockPublicPolicy: true, IgnorePublicAcls: true, RestrictPublicBuckets: true});
    const policy: any = Object.values(template.findResources('AWS::S3::BucketPolicy'))
        .find((p: any) => p.Properties.Bucket.Ref === bucketId);
    const allows = policy.Properties.PolicyDocument.Statement.filter((s: any) => s.Effect === 'Allow');
    assert.deepEqual(allows.map((s: any) => s.Principal).sort((a: any, b: any) => JSON.stringify(a).localeCompare(JSON.stringify(b))),
        [{Service: 'acm-pca.amazonaws.com'}, {Service: 'acm-pca.amazonaws.com'}, {Service: 'cloudfront.amazonaws.com'}]);
    for (const statement of allows.filter((s: any) => s.Principal.Service === 'acm-pca.amazonaws.com')) {
      assert.deepEqual(statement.Condition.StringEquals, {'aws:SourceAccount': {Ref: 'AWS::AccountId'}});
      assert.ok(statement.Condition.ArnLike['aws:SourceArn']);
    }
    const cloudFront = allows.find((s: any) => s.Principal.Service === 'cloudfront.amazonaws.com');
    assert.equal(cloudFront.Action, 's3:GetObject');
    const [distributionId] = Object.keys(template.findResources('AWS::CloudFront::Distribution'));
    assert.match(JSON.stringify(cloudFront.Condition), new RegExp(distributionId));
    const config = resources[distributionId].Properties.DistributionConfig;
    assert.equal(config.Aliases, undefined, 'served from the distribution\'s own domain name');
    assert.equal(config.Origins.length, 1);
    assert.equal(config.Origins[0].OriginPath, '/crl');
    assert.ok(config.Origins[0].OriginAccessControlId);
    assert.deepEqual(config.DefaultCacheBehavior.AllowedMethods, ['GET', 'HEAD']);
    assert.equal(config.DefaultCacheBehavior.ViewerProtocolPolicy, 'redirect-to-https');
    assert.equal(config.DefaultCacheBehavior.CachePolicyId, '4135ea2d-6df8-44a3-9df3-4b5a84be39ad'); // CachingDisabled
    // AWS Private CA checks its bucket access when a CA is created.
    for (const [id, ca] of Object.entries(template.findResources('AWS::ACMPCA::CertificateAuthority'))) {
      assert.ok([(ca as any).DependsOn].flat().includes(Object.entries(template.findResources('AWS::S3::BucketPolicy'))
          .find(([, p]: any) => p.Properties.Bucket.Ref === bucketId)![0]), `${id} depends on the CRL bucket policy`);
      const crl = (ca as any).Properties.RevocationConfiguration.CrlConfiguration;
      assert.equal(crl.CustomCname, undefined, 'a custom CNAME cannot be combined with OmitExtension');
      assert.deepEqual(crl.CrlDistributionPointExtensionConfiguration, {OmitExtension: true});
    }
  }
});
