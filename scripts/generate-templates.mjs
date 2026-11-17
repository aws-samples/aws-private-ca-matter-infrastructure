#!/usr/bin/env node
/*
 * Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
 * SPDX-License-Identifier: MIT-0
 */

import {spawnSync} from 'node:child_process';
import {
    chmodSync,
    copyFileSync,
    cpSync,
    existsSync,
    mkdirSync,
    mkdtempSync,
    readFileSync,
    readdirSync,
    renameSync,
    rmSync,
    statSync,
    utimesSync,
    writeFileSync,
} from 'node:fs';
import {tmpdir} from 'node:os';
import {basename, dirname, join, relative, resolve} from 'node:path';
import {fileURLToPath} from 'node:url';
import {stringify} from 'yaml';

const repositoryRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const assemblyDirectory = join(repositoryRoot, 'build', 'cdk.out');
const templatesDirectory = join(repositoryRoot, 'templates');
const outputAssetsDirectory = join(templatesDirectory, 'assets');
const cdkExecutable = join(repositoryRoot, 'node_modules', '.bin', 'cdk');
const normalizedDate = new Date('1980-01-01T00:00:00.000Z');
const temporaryRoot = mkdtempSync(join(tmpdir(), 'matter-template-generation-'));
const temporaryAssetsDirectory = join(temporaryRoot, 'assets');
mkdirSync(temporaryAssetsDirectory);

function run(command, args, options = {}) {
    const result = spawnSync(command, args, {
        cwd: repositoryRoot,
        encoding: 'utf8',
        env: {
            ...process.env,
            CDK_DEFAULT_ACCOUNT: '123456789012',
            CDK_DEFAULT_REGION: 'us-west-2',
        },
        maxBuffer: 50 * 1024 * 1024,
        ...options,
    });
    if (result.status !== 0) {
        throw new Error(`${command} ${args.join(' ')} failed:\n${result.stdout}${result.stderr}`);
    }
    return result.stdout;
}

function removeFrameworkMetadata(value) {
    if (Array.isArray(value)) {
        value.forEach(removeFrameworkMetadata);
        return;
    }
    if (value === null || typeof value !== 'object') {
        return;
    }

    const metadata = value.Metadata;
    if (metadata?.checkov === undefined) {
        delete value.Metadata;
    } else {
        value.Metadata = {checkov: metadata.checkov};
    }
    Object.values(value).forEach(removeFrameworkMetadata);
}

function listFiles(directory) {
    const files = [];
    for (const entry of readdirSync(directory, {withFileTypes: true}).sort((left, right) => left.name.localeCompare(right.name))) {
        const entryPath = join(directory, entry.name);
        if (entry.isDirectory()) {
            files.push(...listFiles(entryPath));
        } else if (entry.isFile()) {
            files.push(entryPath);
        } else {
            throw new Error(`Unsupported asset entry: ${entryPath}`);
        }
    }
    return files;
}

function createDeterministicZip(sourceDirectory, destination) {
    const stagingDirectory = join(temporaryRoot, `staging-${basename(destination, '.zip')}`);
    rmSync(stagingDirectory, {recursive: true, force: true});
    rmSync(destination, {force: true});
    cpSync(sourceDirectory, stagingDirectory, {recursive: true});
    const files = listFiles(stagingDirectory);
    if (files.length === 0) {
        throw new Error(`Cannot package empty asset directory: ${sourceDirectory}`);
    }
    const entries = files.map(file => relative(stagingDirectory, file));
    for (const file of files) {
        chmodSync(file, 0o644);
        utimesSync(file, normalizedDate, normalizedDate);
    }
    run('zip', ['-X', '-q', destination, ...entries], {cwd: stagingDirectory});
}

function assetName(logicalId, resource) {
    const handler = resource.Properties?.Handler;
    if (handler === '__entrypoint__.handler') {
        return 'LambdaFunctionUtils.zip';
    }
    if (handler === 'com.sample.Handler') {
        return 'DACIssuingLambda.zip';
    }
    if (logicalId.startsWith('AWS679f53fac002430cb0da5b7982bd2287')) {
        return 'PcaAwsCall.zip';
    }
    throw new Error(`No standalone asset name is defined for Lambda ${logicalId} (${handler})`);
}

function materializeAsset(asset, destination) {
    const source = join(assemblyDirectory, asset.source.path);
    if (asset.source.packaging === 'zip') {
        createDeterministicZip(source, destination);
        return;
    }
    if (asset.source.packaging === 'file' && statSync(source).isFile()) {
        copyFileSync(source, destination);
        return;
    }
    throw new Error(`Unsupported file asset ${asset.source.path} (${asset.source.packaging})`);
}

function processAssembly(stackName, outputName) {
    const templatePath = join(assemblyDirectory, `${stackName}.template.json`);
    const manifestPath = join(assemblyDirectory, `${stackName}.assets.json`);
    const template = JSON.parse(readFileSync(templatePath, 'utf8'));
    const manifest = JSON.parse(readFileSync(manifestPath, 'utf8'));
    const assetsByObjectKey = new Map();

    for (const asset of Object.values(manifest.files)) {
        if (asset.source.packaging === 'file' && asset.source.path.endsWith('.template.json')) {
            continue;
        }
        for (const destination of Object.values(asset.destinations)) {
            assetsByObjectKey.set(destination.objectKey, asset);
        }
    }

    template.Parameters ??= {};
    template.Parameters = {
        deploymentAssetsBucketName: {
            Type: 'String',
            Description: 'Name of the private S3 bucket containing the standalone Lambda ZIP assets.',
            AllowedPattern: '^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$',
            ConstraintDescription: 'must be a valid S3 bucket name',
        },
        ...template.Parameters,
    };
    delete template.Parameters.BootstrapVersion;
    delete template.Rules;
    delete template.Resources.CDKMetadata;
    if (template.Conditions !== undefined) {
        delete template.Conditions.CDKMetadataAvailable;
        if (Object.keys(template.Conditions).length === 0) {
            delete template.Conditions;
        }
    }
    removeFrameworkMetadata(template);

    const referencedAssets = new Set();
    for (const [logicalId, resource] of Object.entries(template.Resources)) {
        if (resource.Type !== 'AWS::Lambda::Function' || resource.Properties?.Code?.S3Key === undefined) {
            continue;
        }
        const key = resource.Properties.Code.S3Key;
        const asset = assetsByObjectKey.get(key);
        if (asset === undefined) {
            throw new Error(`No cloud assembly asset matches ${logicalId} key ${key}`);
        }
        const name = assetName(logicalId, resource);
        const destination = join(temporaryAssetsDirectory, name);
        if (!referencedAssets.has(name)) {
            materializeAsset(asset, destination);
            referencedAssets.add(name);
        }
        resource.Properties.Code = {
            S3Bucket: {Ref: 'deploymentAssetsBucketName'},
            S3Key: name,
        };
    }

    const yaml = stringify(template, {lineWidth: 0})
        .split('\n')
        .map(line => line.trimEnd())
        .join('\n');
    writeFileSync(join(temporaryRoot, outputName), yaml, 'utf8');
    return referencedAssets;
}

try {
    if (!existsSync(join(repositoryRoot, 'lambda', 'build', 'distributions', 'lambda.zip'))) {
        throw new Error('Missing lambda/build/distributions/lambda.zip; run the documented Gradle build first.');
    }

    run('npm', ['run', 'build']);
    const outputs = [
        {stackName: 'MatterStackPAA', outputName: 'PAAStack.yaml', context: ['--context', 'generatePaa=1']},
        {stackName: 'MatterStackPAI', outputName: 'PAIStack.yaml', context: ['--context', 'generatePaiCnt=2']},
    ];
    const allReferencedAssets = new Set();

    for (const output of outputs) {
        rmSync(assemblyDirectory, {recursive: true, force: true});
        run(cdkExecutable, [
            'synth',
            ...output.context,
            '--no-lookups',
            '--path-metadata', 'false',
            '--asset-metadata', 'false',
            '--version-reporting', 'false',
            '--quiet',
        ]);
        for (const asset of processAssembly(output.stackName, output.outputName)) {
            allReferencedAssets.add(asset);
        }
    }

    const expectedAssets = ['DACIssuingLambda.zip', 'LambdaFunctionUtils.zip', 'PcaAwsCall.zip'];
    for (const expectedAsset of expectedAssets) {
        if (!allReferencedAssets.has(expectedAsset)) {
            throw new Error(`Generated templates did not reference expected asset ${expectedAsset}`);
        }
    }

    mkdirSync(outputAssetsDirectory, {recursive: true});
    for (const existingAsset of readdirSync(outputAssetsDirectory)) {
        rmSync(join(outputAssetsDirectory, existingAsset), {recursive: true, force: true});
    }
    for (const output of outputs) {
        renameSync(join(temporaryRoot, output.outputName), join(templatesDirectory, output.outputName));
    }
    for (const asset of expectedAssets) {
        renameSync(join(temporaryAssetsDirectory, asset), join(outputAssetsDirectory, asset));
    }
    console.log('Generated deterministic standalone templates and Lambda assets without AWS calls.');
} finally {
    rmSync(temporaryRoot, {recursive: true, force: true});
}
