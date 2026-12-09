/**
 * Builds interop-record.json for make-interop.sh, from the example record and tokens made by
 * OpenSSL. Not run by the tests.
 *
 *   tsx interop-record.ts start <record.json>                  copies the example
 *   tsx interop-record.ts imprint <record.json> <pointer>      SHA-256 of that signature, hex
 *   tsx interop-record.ts stamp <record.json> <pointer> <file> puts the base64 token in <file>
 *                                                              on that signature and seals again
 */
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { readExample, signaturesOf, type ConsentRecord } from '../../helpers';
import { signatureOctets, stampRecord } from '../../tsa-helpers';

function read(file: string): ConsentRecord {
  return JSON.parse(readFileSync(file, 'utf8')) as ConsentRecord;
}

function write(file: string, record: ConsentRecord): void {
  writeFileSync(file, `${JSON.stringify(record, null, 2)}\n`);
}

function signatureAt(record: ConsentRecord, pointer: string) {
  const found = signaturesOf(record).find(({ at }) => at === pointer);
  if (found === undefined) throw new Error(`no signature at ${pointer}`);
  return found.signature;
}

const [command, file, pointer, tokenFile] = process.argv.slice(2);
if (command === 'start' && file !== undefined) {
  write(file, readExample());
} else if (command === 'imprint' && file !== undefined && pointer !== undefined) {
  const octets = signatureOctets(signatureAt(read(file), pointer));
  process.stdout.write(`${createHash('sha256').update(octets).digest('hex')}\n`);
} else if (command === 'stamp' && file !== undefined && pointer !== undefined && tokenFile !== undefined) {
  const token = readFileSync(tokenFile, 'utf8').trim();
  write(file, stampRecord(read(file), new Map([[pointer, () => token]])));
} else {
  process.stderr.write('usage: interop-record.ts start|imprint|stamp <record.json> [<pointer> [<token file>]]\n');
  process.exitCode = 2;
}
