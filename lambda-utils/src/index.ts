/*
 * Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
 * SPDX-License-Identifier: MIT-0
 */

import {
    ACMPCAClient,
    DescribeCertificateAuthorityCommand,
} from '@aws-sdk/client-acm-pca';

function is4DigitHexNumber(value: unknown): value is string {
    return typeof value === 'string' && /^[0-9A-F]{4}$/.test(value);
}

interface CustomResourceEvent {
    RequestType: string;
    ResourceProperties: {
        command: string;
        paaArn?: string;
        paaRegion?: string;
        vid?: string;
        pids?: string[];
    };
}

export async function handler(event: CustomResourceEvent) {
    if (event.RequestType === 'Delete') {
        return {};
    }

    const userMessage = 'should be 4-digit hexadecimal number in all capitals';

    switch (event.ResourceProperties.command) {
        case 'getPaaVendorId': {
            const pcaClient = new ACMPCAClient({
                region: event.ResourceProperties.paaRegion,
            });
            const command = new DescribeCertificateAuthorityCommand({
                CertificateAuthorityArn: event.ResourceProperties.paaArn,
            });
            const response = await pcaClient.send(command);
            const customAttributes = response.CertificateAuthority?.CertificateAuthorityConfiguration?.Subject?.CustomAttributes;
            const vidAttribute = customAttributes?.find(
                id => id.ObjectIdentifier === '1.3.6.1.4.1.37244.2.1',
            );
            if (vidAttribute?.Value === undefined) {
                throw new Error("Provided PAA isn't VID-scoped (no Custom Attribute found in its Subject)");
            }
            if (!is4DigitHexNumber(vidAttribute.Value)) {
                throw new Error(`Invalid PAA with VID ${vidAttribute.Value}, ${userMessage}`);
            }
            return {Data: {Result: vidAttribute.Value}};
        }
        case 'validateVidPid': {
            const {vid, pids} = event.ResourceProperties;
            if (vid !== undefined && !is4DigitHexNumber(vid)) {
                throw new Error(`Invalid VID ${vid}, ${userMessage}`);
            }
            if (pids !== undefined && !pids.every(is4DigitHexNumber)) {
                throw new Error(`Invalid PIDs [${pids}], each ${userMessage}`);
            }
            return {Data: {vid, pids}};
        }
        default:
            throw new Error(`UNKNOWN COMMAND ${event.ResourceProperties.command}`);
    }
}
