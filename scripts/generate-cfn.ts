/*
 * Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
 * SPDX-License-Identifier: MIT-0
 */

import {spawnSync} from 'node:child_process';
import {writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {parse, stringify} from 'yaml';

const repositoryRoot = join(__dirname, '..');
const cdkExecutable = join(repositoryRoot, 'node_modules', '.bin', 'cdk');
const deploymentAssetBucket = {'Fn::Sub': '${AWS::AccountId}-matter-cfn-deployment-assets'};

interface CloudFormationResource {
    Type: string;
    Properties?: Record<string, unknown>;
}

interface CloudFormationTemplate {
    Parameters?: Record<string, unknown>;
    Conditions?: Record<string, unknown>;
    Resources: Record<string, CloudFormationResource>;
    Rules?: Record<string, unknown>;
}

function run(command: string, args: string[]) {
    const result = spawnSync(command, args, {
        cwd: repositoryRoot,
        encoding: 'utf8',
        env: {
            ...process.env,
            CDK_DEFAULT_ACCOUNT: '123456789012',
            CDK_DEFAULT_REGION: 'us-west-2',
        },
        maxBuffer: 50 * 1024 * 1024,
    });
    if (result.status !== 0) {
        throw new Error(`${command} ${args.join(' ')} failed:\n${result.stderr}`);
    }
    return result.stdout;
}

function removeMetadata(value: unknown): void {
    if (Array.isArray(value)) {
        value.forEach(removeMetadata);
        return;
    }
    if (value === null || typeof value !== 'object') {
        return;
    }

    const record = value as Record<string, unknown>;
    const metadata = record.Metadata as Record<string, unknown> | undefined;
    if (metadata?.checkov === undefined) {
        delete record.Metadata;
    } else {
        record.Metadata = {checkov: metadata.checkov};
    }
    Object.values(record).forEach(removeMetadata);
}

function useStandaloneAsset(resource: CloudFormationResource, assetName: string): void {
    resource.Properties!.Code = {
        S3Bucket: deploymentAssetBucket,
        S3Key: assetName,
    };
}

function postProcess(templateText: string): CloudFormationTemplate {
    const yamlStart = templateText.search(/^(?:Description|Parameters|Resources):/m);
    if (yamlStart === -1) {
        throw new Error('CDK synth did not emit a CloudFormation template');
    }
    const template = parse(templateText.slice(yamlStart)) as CloudFormationTemplate;
    delete template.Parameters?.BootstrapVersion;
    delete template.Rules;
    delete template.Resources.CDKMetadata;
    delete template.Conditions?.CDKMetadataAvailable;
    removeMetadata(template);

    for (const [logicalId, resource] of Object.entries(template.Resources)) {
        if (resource.Type !== 'AWS::Lambda::Function' || resource.Properties === undefined) {
            continue;
        }

        const handler = resource.Properties.Handler;
        if (handler === '__entrypoint__.handler') {
            useStandaloneAsset(resource, 'LambdaFunctionUtils.zip');
        } else if (handler === 'com.sample.Handler') {
            useStandaloneAsset(resource, 'DACIssuingLambda.zip');
        } else if (logicalId.startsWith('AWS679f53fac002430cb0da5b7982bd2287')) {
            useStandaloneAsset(resource, 'PcaAwsCall.zip');
        } else if (logicalId.startsWith('LogRetention')) {
            useStandaloneAsset(resource, 'LogRetentionLambda.zip');
        }
    }

    return template;
}

run('npm', ['run', 'build']);

const outputs = [
    {fileName: 'PAAStack.yaml', context: ['--context', 'generatePaa=1']},
    {fileName: 'PAIStack.yaml', context: ['--context', 'generatePaiCnt=2']},
];

for (const output of outputs) {
    const synthesized = run(cdkExecutable, ['synth', ...output.context, '--no-lookups']);
    const template = postProcess(synthesized);
    const serialized = stringify(template, {lineWidth: 0})
        .split('\n')
        .map(line => line.trimEnd())
        .join('\n');
    writeFileSync(
        join(repositoryRoot, 'templates', output.fileName),
        serialized,
        'utf8',
    );
}
