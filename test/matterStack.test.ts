/*
 * Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
 * SPDX-License-Identifier: MIT-0
 */

import assert from 'node:assert/strict';
import {after, before, test} from 'node:test';
import {existsSync, mkdirSync, rmSync, writeFileSync} from 'node:fs';
import {join} from 'node:path';
import * as cdk from 'aws-cdk-lib';
import {App} from 'aws-cdk-lib';
import {Template} from 'aws-cdk-lib/assertions';
import {MatterStack} from '../lib/matterStacks';

const dacLambdaAsset = join(process.cwd(), 'lambda', 'build', 'distributions', 'lambda.zip');
let createdTestAsset = false;

type Resource = {
    Type: string;
    Properties?: Record<string, any>;
    Metadata?: Record<string, any>;
};

type SynthesizedTemplate = {
    Parameters?: Record<string, any>;
    Resources: Record<string, Resource>;
};

before(() => {
    if (!existsSync(dacLambdaAsset)) {
        mkdirSync(join(process.cwd(), 'lambda', 'build', 'distributions'), {recursive: true});
        writeFileSync(dacLambdaAsset, Buffer.from('504b0506000000000000000000000000000000000000', 'hex'));
        createdTestAsset = true;
    }
});

after(() => {
    if (createdTestAsset) {
        rmSync(join(process.cwd(), 'lambda', 'build'), {recursive: true});
    }
});

function synthesize(genPaiCnt: string | undefined): {assertions: Template; template: SynthesizedTemplate} {
    const app = new cdk.App({context: genPaiCnt === undefined ? {generatePaa: '1'} : {}});
    const stack = new MatterStack(app, 'MyTestStack', '', genPaiCnt);
    const assertions = Template.fromStack(stack);
    return {assertions, template: assertions.toJSON() as SynthesizedTemplate};
}

function resourcesOfType(template: SynthesizedTemplate, type: string): Array<[string, Resource]> {
    return Object.entries(template.Resources).filter(([, resource]) => resource.Type === type);
}

function policyStatements(template: SynthesizedTemplate): any[] {
    const statements: any[] = [];
    for (const [, resource] of Object.entries(template.Resources)) {
        const document = resource.Type === 'AWS::IAM::Policy'
            ? resource.Properties?.PolicyDocument
            : resource.Type.endsWith('Policy')
                ? resource.Properties?.PolicyDocument ?? resource.Properties?.Policy
                : undefined;
        if (document?.Statement !== undefined) {
            statements.push(...(Array.isArray(document.Statement) ? document.Statement : [document.Statement]));
        }
    }
    return statements;
}

function flattenedActions(statement: any): string[] {
    const actions = statement.Action ?? [];
    return (Array.isArray(actions) ? actions : [actions]).map(String);
}

function assertSecureBuckets(template: SynthesizedTemplate): void {
    const buckets = resourcesOfType(template, 'AWS::S3::Bucket');
    assert.ok(buckets.length >= 3);

    const bucketsWithoutLogging: Array<[string, Resource]> = [];
    for (const [logicalId, bucket] of buckets) {
        assert.deepEqual(bucket.Properties?.PublicAccessBlockConfiguration, {
            BlockPublicAcls: true,
            BlockPublicPolicy: true,
            IgnorePublicAcls: true,
            RestrictPublicBuckets: true
        }, `${logicalId} must block every form of public S3 access`);
        assert.equal(bucket.Properties?.VersioningConfiguration?.Status, 'Enabled');
        assert.ok(bucket.Properties?.BucketEncryption, `${logicalId} must be encrypted`);
        if (bucket.Properties?.LoggingConfiguration === undefined) {
            bucketsWithoutLogging.push([logicalId, bucket]);
        }
    }

    assert.equal(bucketsWithoutLogging.length, 1, 'only the access-log sink may omit recursive access logging');
    assert.deepEqual(bucketsWithoutLogging[0][1].Metadata?.checkov?.skip, [{
        id: 'CKV_AWS_18',
        comment: 'This dedicated log sink cannot recursively send S3 access logs to itself.'
    }]);

    for (const statement of policyStatements(template)) {
        if (statement.Effect === 'Allow') {
            assert.notEqual(statement.Principal, '*', 'Allow policies must not use an unconditional wildcard principal');
            assert.notEqual(statement.Principal?.AWS, '*', 'Allow policies must not use an unconditional wildcard AWS principal');
        }
    }
}

function assertCloudFrontCrlDelivery(template: SynthesizedTemplate): void {
    assert.equal(template.Parameters?.crlDomainName?.Default, undefined);
    assert.match(template.Parameters?.crlCertificateArn?.AllowedPattern, /acm:us-east-1/);
    assert.equal(template.Parameters?.crlCertificateArn?.Default, undefined);
    assert.equal(resourcesOfType(template, 'AWS::CloudFront::OriginAccessControl').length, 1);
    const distributions = resourcesOfType(template, 'AWS::CloudFront::Distribution');
    assert.equal(distributions.length, 1);
    const distribution = distributions[0][1].Properties?.DistributionConfig;
    assert.deepEqual(distribution.DefaultCacheBehavior.AllowedMethods, ['GET', 'HEAD']);
    assert.equal(distribution.DefaultCacheBehavior.ViewerProtocolPolicy, 'redirect-to-https');
    assert.equal(distribution.ViewerCertificate.MinimumProtocolVersion, 'TLSv1.2_2021');
    assert.deepEqual(distribution.Aliases, [{Ref: 'crlDomainName'}]);
    assert.deepEqual(distribution.ViewerCertificate.AcmCertificateArn, {Ref: 'crlCertificateArn'});
    assert.ok(distribution.Origins[0].OriginAccessControlId);

    for (const [, ca] of resourcesOfType(template, 'AWS::ACMPCA::CertificateAuthority')) {
        const crl = ca.Properties?.RevocationConfiguration?.CrlConfiguration;
        assert.equal(crl.S3ObjectAcl, 'BUCKET_OWNER_FULL_CONTROL');
        assert.deepEqual(crl.CustomCname, {Ref: 'crlDomainName'});
    }
}

function assertEncryptionAndRuntimes(template: SynthesizedTemplate): void {
    const keys = resourcesOfType(template, 'AWS::KMS::Key');
    assert.ok(keys.length >= 3);
    for (const [logicalId, key] of keys) {
        assert.equal(key.Properties?.EnableKeyRotation, true, `${logicalId} must rotate`);
    }

    for (const [logicalId, logGroup] of resourcesOfType(template, 'AWS::Logs::LogGroup')) {
        assert.ok(logGroup.Properties?.KmsKeyId, `${logicalId} must use a customer-managed KMS key`);
    }
    for (const [, vault] of resourcesOfType(template, 'AWS::Backup::BackupVault')) {
        assert.ok(vault.Properties?.EncryptionKeyArn);
    }
    for (const [, trail] of resourcesOfType(template, 'AWS::CloudTrail::Trail')) {
        assert.ok(trail.Properties?.KMSKeyId);
        assert.equal(trail.Properties?.EnableLogFileValidation, true);
    }
    for (const [logicalId, fn] of resourcesOfType(template, 'AWS::Lambda::Function')) {
        assert.ok(
            ['java21', 'nodejs20.x', 'nodejs22.x', 'nodejs24.x', 'python3.13'].includes(fn.Properties?.Runtime),
            `${logicalId} uses unsupported runtime ${fn.Properties?.Runtime}`
        );
    }

    const serialized = JSON.stringify(template);
    assert.doesNotMatch(serialized, /Custom::LogRetention|LogRetentionLambda/);
}

function assertPaaTrustAndIam(template: SynthesizedTemplate): void {
    const parameters = template.Parameters ?? {};
    for (const parameter of ['adminPrincipalArn', 'auditorPrincipalArn', 'dacIssuerPrincipalArn']) {
        assert.equal(parameters[parameter]?.Type, 'String');
        assert.equal(parameters[parameter]?.Default, undefined);
    }
    assert.equal(parameters.crlBucketName?.Default, '');
    assert.ok(parameters.crlBucketName?.AllowedPattern);

    const expectedTrusts = new Set(['adminPrincipalArn', 'auditorPrincipalArn', 'dacIssuerPrincipalArn']);
    const matterRoles = resourcesOfType(template, 'AWS::IAM::Role')
        .filter(([, role]) => typeof role.Properties?.RoleName === 'string' && role.Properties.RoleName.startsWith('Matter'));
    assert.equal(matterRoles.length, 4);
    for (const [, role] of matterRoles) {
        const principal = role.Properties?.AssumeRolePolicyDocument.Statement[0].Principal?.AWS;
        assert.ok(principal?.Ref && expectedTrusts.has(principal.Ref), 'Matter human roles must trust an explicit principal parameter');
    }

    for (const statement of policyStatements(template)) {
        const actions = flattenedActions(statement);
        const writeAction = actions.some(action => /^(?:acm-pca:IssueCertificate|acm-pca:CreateCertificateAuthority|acm-pca:UpdateCertificateAuthority|acm-pca:DeleteCertificateAuthority|acm-pca:ImportCertificateAuthorityCertificate|acm-pca:RevokeCertificate)$/.test(action));
        if (statement.Effect === 'Allow' && writeAction && statement.Resource === '*') {
            assert.ok(statement.Condition, `wildcard ${actions.join(',')} permission must be condition-constrained`);
        }
    }
}

function assertPaiControls(template: SynthesizedTemplate): void {
    assert.equal(template.Parameters?.crlBucketName?.Default, '');
    assert.ok(template.Parameters?.crlBucketName?.AllowedPattern);

    const javaFunctions = resourcesOfType(template, 'AWS::Lambda::Function')
        .filter(([, fn]) => fn.Properties?.Runtime === 'java21');
    assert.equal(javaFunctions.length, 1);
    assert.equal(javaFunctions[0][1].Properties?.ReservedConcurrentExecutions, 55);
    assert.ok(javaFunctions[0][1].Properties?.LoggingConfig?.LogGroup);

    assert.ok(resourcesOfType(template, 'AWS::SQS::Queue')
        .some(([, queue]) => queue.Properties?.RedrivePolicy !== undefined), 'SQS must retain a redrive policy');

    const pcaStatements = policyStatements(template)
        .filter(statement => flattenedActions(statement).some(action => action.startsWith('acm-pca:')));
    const lambdaStatement = pcaStatements.find(statement => {
        const actions = flattenedActions(statement);
        return actions.includes('acm-pca:IssueCertificate')
            && actions.includes('acm-pca:GetCertificate')
            && actions.includes('acm-pca:GetCertificateAuthorityCertificate');
    });
    assert.ok(lambdaStatement, 'DAC Lambda must have its narrow PCA policy');
    assert.deepEqual(new Set(flattenedActions(lambdaStatement)), new Set([
        'acm-pca:GetCertificateAuthorityCertificate',
        'acm-pca:IssueCertificate',
        'acm-pca:GetCertificate'
    ]));
    assert.equal(lambdaStatement.Condition.StringEquals['aws:ResourceTag/matterCAType'], 'pai');
    assert.notEqual(lambdaStatement.Resource, '*');

    const serialized = JSON.stringify(template);
    for (const [logicalId, customResource] of resourcesOfType(template, 'Custom::AWS')) {
        assert.equal(
            customResource.Properties?.InstallLatestAwsSdk,
            false,
            `${logicalId} must use the runtime-provided AWS SDK`
        );
    }
    assert.doesNotMatch(serialized, /\b1[0-9]{12}\b/);
}

test('Create secure PAA resources', () => {
    const {assertions, template} = synthesize(undefined);
    assertions.resourceCountIs('AWS::ACMPCA::CertificateAuthority', 1);
    assertions.resourceCountIs('AWS::ACMPCA::Certificate', 1);
    assertions.resourceCountIs('AWS::ACMPCA::CertificateAuthorityActivation', 1);
    assertSecureBuckets(template);
    assertCloudFrontCrlDelivery(template);
    assertEncryptionAndRuntimes(template);
    assertPaaTrustAndIam(template);
});

test('Create secure single PAI resources deterministically', () => {
    const first = synthesize('1');
    const second = synthesize('1');
    first.assertions.resourceCountIs('AWS::ACMPCA::CertificateAuthority', 1);
    first.assertions.resourceCountIs('AWS::ACMPCA::Certificate', 0);
    first.assertions.resourceCountIs('AWS::ACMPCA::CertificateAuthorityActivation', 1);
    assert.deepEqual(first.template, second.template);
    assertSecureBuckets(first.template);
    assertCloudFrontCrlDelivery(first.template);
    assertEncryptionAndRuntimes(first.template);
    assertPaiControls(first.template);
});

test('Create secure multiple PAI resources', () => {
    const {assertions, template} = synthesize('5');
    assertions.resourceCountIs('AWS::ACMPCA::CertificateAuthority', 5);
    assertions.resourceCountIs('AWS::ACMPCA::Certificate', 0);
    assertions.resourceCountIs('AWS::ACMPCA::CertificateAuthorityActivation', 5);
    assertSecureBuckets(template);
    assertCloudFrontCrlDelivery(template);
    assertEncryptionAndRuntimes(template);
    assertPaiControls(template);
});
