import { Buffer } from 'buffer';
import { findNodeAtLocation, parseTree, type ParseError } from 'jsonc-parser';
import type { Collateral } from '@phala/dcap-qvl';
import type {
  IntelPcsResponse,
  IntelTdxCollateral,
} from '../types/verification-materials';

function chain(response: IntelPcsResponse, ...names: string[]): string {
  for (const [name, value] of Object.entries(response.headers)) {
    if (names.includes(name.toLowerCase())) return decodeURIComponent(value);
  }
  throw new Error(`Missing ${names[0]}`);
}

function crl(raw: Uint8Array): string {
  const bytes = Buffer.from(raw);
  const text = bytes.toString('utf8').trim();
  if (/^(?:[\da-f]{2})+$/i.test(text)) return text;
  if (bytes[0] === 0x30) return bytes.toString('hex');
  throw new Error('Invalid CRL encoding');
}

function signedDocument(body: Uint8Array, field: string) {
  const text = new TextDecoder('utf-8', { fatal: true }).decode(body);
  const errors: ParseError[] = [];
  const tree = parseTree(text, errors, { disallowComments: true });
  const node = tree && findNodeAtLocation(tree, [field]);
  const signature = tree && findNodeAtLocation(tree, ['signature'])?.value;
  if (
    errors.length ||
    node?.type !== 'object' ||
    typeof signature !== 'string' ||
    !/^(?:[\da-f]{2})+$/i.test(signature)
  ) {
    throw new Error(`Invalid signed ${field}`);
  }
  return { raw: text.slice(node.offset, node.offset + node.length), signature };
}

export function decodeIntelCollateral(raw: IntelTdxCollateral): Collateral {
  const tcb = signedDocument(raw.tcbInfo.body, 'tcbInfo');
  const qe = signedDocument(raw.qeIdentity.body, 'enclaveIdentity');
  const pck = raw.pckCertificate;
  return {
    pck_crl_issuer_chain: chain(raw.pckCrl, 'sgx-pck-crl-issuer-chain'),
    pck_crl: crl(raw.pckCrl.body),
    root_ca_crl: crl(raw.rootCaCrl),
    tcb_info_issuer_chain: chain(
      raw.tcbInfo,
      'tcb-info-issuer-chain',
      'sgx-tcb-info-issuer-chain',
    ),
    tcb_info: tcb.raw,
    tcb_info_signature: tcb.signature,
    qe_identity_issuer_chain: chain(
      raw.qeIdentity,
      'sgx-enclave-identity-issuer-chain',
    ),
    qe_identity: qe.raw,
    qe_identity_signature: qe.signature,
    ...(pck && {
      pck_certificate_chain:
        new TextDecoder().decode(pck.body).trimEnd() +
        '\n' +
        chain(pck, 'sgx-pck-certificate-issuer-chain'),
    }),
  };
}
