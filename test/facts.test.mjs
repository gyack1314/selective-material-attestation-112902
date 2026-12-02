import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  parseFact,
  solve,
  analyzeCommitment,
  analyzeDisclosure,
  findMinimalPinningSets,
  constraintKey,
} from '../src/facts.mjs';

const domains = { binder: [2, 3, 4, 5], recycled: [2, 3, 4, 5] };
const factsById = new Map([
  ['r', { constraint: parseFact('binder+recycled=7') }],
  ['storage', { constraint: parseFact('recycled=3') }],
  ['range', { constraint: parseFact('recycled>=3') }],
  ['other', { constraint: parseFact('recycled>=3') }],
]);

test('事实解析支持等式、不等式与线性和', () => {
  assert.deepEqual(parseFact('recycled>=3').op, '>=');
  assert.equal(parseFact('recycled>=3').rhs, 3);
  const sum = parseFact('binder+recycled=7');
  assert.deepEqual(sum.terms, [
    { name: 'binder', coeff: 1 },
    { name: 'recycled', coeff: 1 },
  ]);
  assert.equal(constraintKey(parseFact('recycled>=3')), 'recycled*1>=3');
  assert.throws(() => parseFact('not a fact'), /无法解析/);
  assert.throws(
    () => solve(domains, [parseFact('unknown=1')]),
    /引用了未声明范围/,
  );
});

test('求解器枚举离散可能世界并应用约束', () => {
  const all = solve(domains, []);
  assert.equal(all.length, 16);
  const sum7 = solve(domains, [parseFact('binder+recycled=7')]);
  assert.deepEqual(
    sum7.map((w) => `${w.binder},${w.recycled}`).sort(),
    ['2,5', '3,4', '4,3', '5,2'],
  );
  const exact = solve(domains, [parseFact('recycled=3')]);
  assert.equal(exact.length, 4);
  assert.ok(exact.every((w) => w.recycled === 3));
});

test('承诺分类：精确 / 最低量 / 未证', () => {
  const precise = analyzeCommitment(domains, [parseFact('recycled=3')], 'recycled', 3);
  assert.equal(precise.status, 'precise');
  assert.deepEqual(precise.possible, [3]);
  assert.ok(precise.sufficient);

  const minimum = analyzeCommitment(domains, [parseFact('recycled>=3')], 'recycled', 3);
  assert.equal(minimum.status, 'minimum');
  assert.deepEqual(minimum.possible, [3, 4, 5]);
  assert.ok(minimum.sufficient);

  const unproven = analyzeCommitment(domains, [], 'recycled', 3);
  assert.equal(unproven.status, 'unproven');
  assert.equal(unproven.sufficient, false);

  const contradicted = analyzeCommitment(
    domains,
    [parseFact('recycled<=2')],
    'recycled',
    3,
  );
  assert.equal(contradicted.status, 'unproven');
  assert.equal(contradicted.kind, 'contradicts-threshold');

  const noWorlds = analyzeCommitment(
    domains,
    [parseFact('recycled=3'), parseFact('recycled=4')],
    'recycled',
    3,
  );
  assert.equal(noWorlds.status, 'unproven');
  assert.equal(noWorlds.kind, 'contradicted');
});

test('保护项唯一性：r 单独不锁定 binder，r+storage 锁定 binder=4', () => {
  const rOnly = analyzeDisclosure(domains, ['binder'], [factsById.get('r').constraint]);
  assert.equal(rOnly.safe, true);
  assert.deepEqual(rOnly.possible.binder, [2, 3, 4, 5]);

  const rRange = analyzeDisclosure(
    domains,
    ['binder'],
    [factsById.get('r').constraint, factsById.get('range').constraint],
  );
  assert.equal(rRange.safe, true);
  assert.deepEqual(rRange.possible.binder, [2, 3, 4]);

  const rStorage = analyzeDisclosure(
    domains,
    ['binder'],
    [factsById.get('r').constraint, factsById.get('storage').constraint],
  );
  assert.equal(rStorage.safe, false);
  assert.deepEqual(rStorage.pinned, { binder: 4 });
  assert.deepEqual(rStorage.possible.binder, [4]);
});

test('极小锁定组合只返回 {r,storage}，不含超集', () => {
  const leaks = findMinimalPinningSets(domains, ['binder'], factsById, [
    'r',
    'storage',
    'range',
    'other',
  ]);
  assert.equal(leaks.length, 1);
  assert.deepEqual(leaks[0].ids, ['r', 'storage']);
  assert.deepEqual(leaks[0].pinned, { binder: 4 });
});

test('相同投影的不同 id 是独立约束来源但知识上等价', () => {
  const twoSources = analyzeDisclosure(domains, ['binder'], [
    factsById.get('range').constraint,
    factsById.get('other').constraint,
  ]);
  assert.equal(twoSources.safe, true);
  assert.deepEqual(twoSources.possible.binder, [2, 3, 4, 5]);
});
