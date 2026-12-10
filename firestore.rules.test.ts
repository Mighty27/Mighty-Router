import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const rulesContent = fs.readFileSync(path.resolve('firestore.rules'), 'utf-8');
const blueprint = JSON.parse(fs.readFileSync(path.resolve('firebase-blueprint.json'), 'utf-8'));

test('firestore.rules enforces all Eight Pillars and Dirty Dozen invariants', () => {
  assert.match(rulesContent, /rules_version\s*=\s*'2'/);
  assert.match(rulesContent, /match \/\{document=\*\*\}\s*\{\s*allow read, write: if false;/);
  assert.match(rulesContent, /email_verified == true/);
  assert.match(rulesContent, /isValidId\(userId\)/);
  assert.match(rulesContent, /isValidUserProfile\(incoming\(\), userId\)/);
  assert.match(rulesContent, /isValidEncryptedVault\(incoming\(\), userId\)/);
  assert.match(rulesContent, /incoming\(\)\.role == 'user'/);
  assert.match(rulesContent, /affectedKeys\(\)\.hasOnly\(\['displayName', 'updatedAt'\]\)/);
  assert.match(rulesContent, /resource\.data\.ownerId == request\.auth\.uid/);
  assert.match(rulesContent, /exists\(\/databases\/\$\(database\)\/documents\/users\/\$\(userId\)\)/);
  assert.match(rulesContent, /match \/gatewayPools\/\{poolId\}/);
  assert.match(rulesContent, /allow list: if false;/);
  assert.match(rulesContent, /isValidGatewayPool\(incoming\(\), poolId\)/);
  assert.match(rulesContent, /match \/gatewayConfig\/\{configId\}/);
  assert.match(rulesContent, /isValidGatewayConfig\(incoming\(\)\)/);
});

test('firebase-blueprint.json strictly aligns with UserProfile, EncryptedVaultDoc, GatewayPoolDoc, and GatewayPublicStatus schemas', () => {
  assert.ok(blueprint.entities.UserProfile);
  assert.ok(blueprint.entities.EncryptedVaultDoc);
  assert.ok(blueprint.entities.GatewayPoolDoc);
  assert.ok(blueprint.entities.GatewayPublicStatus);
  assert.ok(blueprint.firestore['/users/{userId}']);
  assert.ok(blueprint.firestore['/users/{userId}/vault/{vaultDocId}']);
  assert.ok(blueprint.firestore['/gatewayPools/{poolId}']);
  assert.ok(blueprint.firestore['/gatewayConfig/{configId}']);
  assert.equal(blueprint.entities.UserProfile.properties.displayName.maxLength, 80);
  assert.equal(blueprint.entities.EncryptedVaultDoc.properties.ct.maxLength, 120000);
  assert.equal(blueprint.entities.GatewayPoolDoc.properties.ct.maxLength, 120000);
});
