#!/usr/bin/env node
/**
 * TypeScript implementation of NEAR AI Cloud Signature Verifier
 * Minimal guide for checking signed chat responses.
 */

import * as crypto from 'crypto';
import * as https from 'https';
import * as http from 'http';
import { URL } from 'url';
import { ethers } from 'ethers';
import {
  checkCpuTee,
  checkGpu,
  showSigstoreProvenance,
  snpOptionsFromArgs,
  verifyGatewayTlsBinding,
  AttestationReport
} from './model_verifier';
import { SnpOptions } from './snp_verifier';

const API_KEY = process.env.API_KEY || '';
const BASE_URL = process.env.BASE_URL || 'https://cloud-api.near.ai';

interface SignaturePayload {
  text: string;
  signature: string;
  signing_address: string;
}

interface ChatCompletionRequest {
  model: string;
  messages: Array<{ role: string; content: string }>;
  stream: boolean;
  max_tokens: number;
}

interface ChatCompletionResponse {
  id: string;
  choices: Array<{
    message: {
      content: string;
    };
  }>;
}

/**
 * Make HTTP request and return JSON response
 */
async function makeRequest(url: string, options: any = {}): Promise<any> {
  return new Promise((resolve, reject) => {
    const urlObj = new URL(url);
    const isHttps = urlObj.protocol === 'https:';
    const client = isHttps ? https : http;
    
    const requestOptions = {
      hostname: urlObj.hostname,
      port: urlObj.port || (isHttps ? 443 : 80),
      path: urlObj.pathname + urlObj.search,
      method: options.method || 'GET',
      headers: options.headers || {},
      timeout: options.timeout || 30000
    };

    const req = client.request(requestOptions, (res) => {
      let data = '';
      res.on('data', (chunk) => {
        data += chunk;
      });
      res.on('end', () => {
        try {
          resolve(JSON.parse(data));
        } catch (error) {
          reject(new Error(`Failed to parse JSON response: ${error}`));
        }
      });
    });

    req.on('error', reject);
    req.on('timeout', () => {
      req.destroy();
      reject(new Error('Request timeout'));
    });

    if (options.body) {
      req.write(options.body);
    }
    req.end();
  });
}

/**
 * Calculate SHA256 hash of text
 */
function sha256Text(text: string): string {
  return crypto.createHash('sha256').update(text).digest('hex');
}

/**
 * Fetch signature for a chat completion
 */
async function fetchSignature(chatId: string, model: string, signingAlgo: string = 'ecdsa'): Promise<SignaturePayload> {
  const url = `${BASE_URL}/v1/signature/${chatId}?model=${encodeURIComponent(model)}&signing_algo=${encodeURIComponent(signingAlgo)}`;
  const headers = { Authorization: `Bearer ${API_KEY}` };
  return await makeRequest(url, { headers });
}

/**
 * Recover Ethereum address from ECDSA signature
 */
function recoverSigner(text: string, signature: string): string {
  return ethers.utils.verifyMessage(text, signature);
}

/**
 * Fetch attestation for a specific signing address (model attestation path; no include_tls_fingerprint).
 */
async function fetchAttestationFor(signingAddress: string, model: string): Promise<[AttestationReport, string]> {
  const nonce = crypto.randomBytes(32).toString('hex');
  const url = `${BASE_URL}/v1/attestation/report?model=${encodeURIComponent(model)}&nonce=${nonce}&signing_algo=ecdsa&signing_address=${encodeURIComponent(signingAddress)}`;
  const headers = { Authorization: `Bearer ${API_KEY}` };
  const report = await makeRequest(url, { headers });

  let attestation: AttestationReport;
  if (report.model_attestations) {
    attestation = report.model_attestations.find(
      (item: AttestationReport) => item.signing_address.toLowerCase() === signingAddress.toLowerCase()
    )!;
  } else {
    attestation = report as unknown as AttestationReport;
  }

  return [attestation, nonce];
}

/**
 * Verify model attestation (CPU TEE evidence + report data + GPU + sigstore). TLS PEM binding is handled in model_verifier.verifyGatewayTlsBinding.
 */
async function checkAttestation(
  signingAddress: string,
  attestation: AttestationReport,
  nonce: string,
  snpOptions?: SnpOptions,
): Promise<void> {
  const effectiveSnpOptions = snpOptions ?? snpOptionsFromArgs([]);
  await checkCpuTee(attestation, nonce, effectiveSnpOptions);
  await checkGpu(attestation, nonce);
  await showSigstoreProvenance(attestation);
}

/**
 * Verify a chat completion signature and attestation.
 * @param verifyTls if true, runs gateway TLS binding verification via model_verifier (separate fetch with include_tls_fingerprint=true).
 */
async function verifyChat(
  chatId: string,
  requestBody: string,
  responseText: string,
  label: string,
  model: string,
  verifyTls: boolean = false,
  snpOptions?: SnpOptions,
): Promise<void> {
  const effectiveSnpOptions = snpOptions ?? snpOptionsFromArgs([]);
  const requestHash = sha256Text(requestBody);
  const responseHash = sha256Text(responseText);

  console.log(`\n--- ${label} ---`);
  const signaturePayload = await fetchSignature(chatId, model);
  console.log(JSON.stringify(signaturePayload, null, 2));

  const hashedText = signaturePayload.text;
  const parts = hashedText.split(':');
  if (parts.length !== 2 && parts.length !== 3) {
    throw new Error(
      `Invalid signature payload text format: expected 2 or 3 colon-separated parts, got ${parts.length}: "${hashedText}"`,
    );
  }
  const requestHashServer = parts.length === 3 ? parts[1]! : parts[0]!;
  const responseHashServer = parts.length === 3 ? parts[2]! : parts[1]!;
  console.log('Request hash matches:', requestHash === requestHashServer);
  console.log('Response hash matches:', responseHash === responseHashServer);

  const signature = signaturePayload.signature;
  const signingAddress = signaturePayload.signing_address;
  const recovered = recoverSigner(hashedText, signature);
  console.log('Signature valid:', recovered.toLowerCase() === signingAddress.toLowerCase());

  if (verifyTls) {
    await verifyGatewayTlsBinding(signingAddress, model, 'ecdsa', effectiveSnpOptions);
  }

  const [attestation, nonce] = await fetchAttestationFor(signingAddress, model);
  if (!attestation || "error" in attestation) {
    console.log(`Attestation not found for signing address: ${signingAddress}.`, attestation);
    return;
  }
  console.log('\nAttestation signer:', attestation.signing_address);
  console.log('Attestation nonce:', nonce);
  await checkAttestation(signingAddress, attestation, nonce, effectiveSnpOptions);
}

/**
 * Streaming example
 */
async function streamingExample(
  model: string,
  verifyTls: boolean = false,
  snpOptions?: SnpOptions,
): Promise<void> {
  const body: ChatCompletionRequest = {
    model,
    messages: [{ role: 'user', content: 'Hello, how are you?' }],
    stream: true,
    max_tokens: 1
  };
  
  const bodyJson = JSON.stringify(body);

  return new Promise((resolve, reject) => {
    const urlObj = new URL(`${BASE_URL}/v1/chat/completions`);
    const isHttps = urlObj.protocol === 'https:';
    const client = isHttps ? https : http;

    const requestOptions = {
      hostname: urlObj.hostname,
      port: urlObj.port || (isHttps ? 443 : 80),
      path: urlObj.pathname,
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${API_KEY}`
      },
      timeout: 30000
    };

    const req = client.request(requestOptions, (res) => {
      if (res.statusCode !== 200) {
        let errorData = '';
        res.on('data', (chunk) => {
          errorData += chunk.toString();
        });
        res.on('end', () => {
          reject(new Error(`HTTP ${res.statusCode}: ${errorData}`));
        });
        res.on('error', reject);
        return;
      }

      let buffer = '';
      let responseText = '';
      let chatId: string | null = null;
      
      res.on('data', (chunk) => {
        buffer += chunk.toString();
        responseText += chunk.toString();
        
        let newlineIndex;
        while ((newlineIndex = buffer.indexOf('\n')) !== -1) {
          const line = buffer.substring(0, newlineIndex).trim();
          buffer = buffer.substring(newlineIndex + 1);
          
          if (line.length === 0 || line.startsWith(':')) {
            continue;
          }
          
          if (line.startsWith('data: ') && chatId === null) {
            const dataStr = line.substring(6);
            if (dataStr === '[DONE]') {
              continue;
            }
            try {
              const data = JSON.parse(dataStr);
              if (data.id) {
                chatId = data.id;
              }
            } catch {
              // ignore
            }
          }
        }
      });
      
      res.on('end', async () => {
        if (!chatId) {
          reject(new Error('Failed to extract chat ID from streaming response'));
          return;
        }
        try {
          await verifyChat(chatId, bodyJson, responseText, 'Streaming example', model, verifyTls, snpOptions);
          resolve();
        } catch (error) {
          reject(error);
        }
      });
    });

    req.on('error', reject);
    req.on('timeout', () => {
      req.destroy();
      reject(new Error('Request timeout'));
    });

    req.write(bodyJson);
    req.end();
  });
}

/**
 * Non-streaming example
 */
async function nonStreamingExample(
  model: string,
  verifyTls: boolean = false,
  snpOptions?: SnpOptions,
): Promise<void> {
  const body: ChatCompletionRequest = {
    model,
    messages: [{ role: 'user', content: 'Hello, how are you?' }],
    stream: false,
    max_tokens: 1
  };
  
  const bodyJson = JSON.stringify(body);
  const response = await makeRequest(`${BASE_URL}/v1/chat/completions`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Authorization': `Bearer ${API_KEY}`
    },
    body: bodyJson
  });

  const payload: ChatCompletionResponse = response;
  const chatId = payload.id;
  await verifyChat(chatId, bodyJson, JSON.stringify(response), 'Non-streaming example', model, verifyTls, snpOptions);
}

/**
 * Main function
 */
async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const modelIndex = args.indexOf('--model');
  const model = modelIndex !== -1 && args[modelIndex + 1] ? args[modelIndex + 1] : 'deepseek-ai/DeepSeek-V3.1';
  const verifyTls = args.includes('--verify-tls');
  const snpOptions = snpOptionsFromArgs(args);

  if (!API_KEY) {
    console.log('Error: API_KEY environment variable is required');
    console.log('Set it with: export API_KEY=your-api-key');
    return;
  }

  if (verifyTls) {
    console.log('TLS PEM binding: handled in model_verifier.verifyGatewayTlsBinding (--verify-tls)');
  }
  await streamingExample(model, verifyTls, snpOptions);
  await nonStreamingExample(model, verifyTls, snpOptions);
}

if (require.main === module) {
  main().catch(console.error);
}

export {
  fetchSignature,
  recoverSigner,
  fetchAttestationFor,
  checkAttestation,
  verifyChat,
  streamingExample,
  nonStreamingExample,
  SignaturePayload,
  ChatCompletionRequest,
  ChatCompletionResponse
};
