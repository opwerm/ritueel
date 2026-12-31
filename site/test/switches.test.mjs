import assert from 'node:assert/strict';
import { test } from 'node:test';
import { SWITCHES, addressWith, choose } from '../lib/switches.mjs';

test('a switch shows what is asked for when the page has it', () => {
  assert.equal(choose(['cards', 'cloud', 'file'], 'file'), 'file');
  assert.equal(choose(['app', 'cli'], 'cli'), 'cli');
});

test('without a usable wish a switch shows the first that the page has', () => {
  assert.equal(choose(['cards', 'cloud'], null), 'cards');
  assert.equal(choose(['cards', 'cloud'], 'moon'), 'cards');
  assert.equal(choose(['app', 'cli'], undefined), 'app');
});

test('the place stands in the address, and the rest of the address stays', () => {
  assert.equal(addressWith('https://ritueel.id/guides/x/', 'cloud'), '/guides/x/?place=cloud');
  assert.equal(addressWith('https://ritueel.id/guides/x/?place=file&a=1#h', 'cards'), '/guides/x/?place=cards&a=1#h');
});

test('there are two switches: the place and the way', () => {
  assert.deepEqual(
    SWITCHES.map((s) => s.name),
    ['place', 'way'],
  );
});
