import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import {
  assertFails,
  assertSucceeds,
  initializeTestEnvironment,
  type RulesTestEnvironment,
} from '@firebase/rules-unit-testing';

const FIRESTORE_RULES_PATH = path.resolve(process.cwd(), 'firestore.rules');
const STORAGE_RULES_PATH = path.resolve(process.cwd(), 'storage.rules');
const BLUEPRINT_PATH = path.resolve(process.cwd(), 'firebase-blueprint.json');
const CONFIG_PATH = path.resolve(process.cwd(), 'firebase-applet-config.json');

async function isTcpPortOpen(host: string, port: number): Promise<boolean> {
  return new Promise((resolve) => {
    const socket = net.createConnection({ host, port });
    const done = (ok: boolean) => {
      socket.destroy();
      resolve(ok);
    };
    socket.setTimeout(500);
    socket.once('connect', () => done(true));
    socket.once('timeout', () => done(false));
    socket.once('error', () => done(false));
  });
}

test('firestore.rules and storage.rules static invariants and blueprint coverage', () => {
  const rulesText = fs.readFileSync(FIRESTORE_RULES_PATH, 'utf8');
  const storageRulesText = fs.readFileSync(STORAGE_RULES_PATH, 'utf8');
  const blueprint = JSON.parse(fs.readFileSync(BLUEPRINT_PATH, 'utf8')) as {
    firestore: Record<string, unknown>;
  };

  assert.equal(
    rulesText.includes('!isSignedIn()'),
    false,
    'firestore.rules must NEVER contain !isSignedIn() bypass'
  );
  assert.equal(
    rulesText.includes('fileDataUrl'),
    false,
    'firestore.rules must NOT permit fileDataUrl fields'
  );
  assert.equal(
    /@gmail\.com/i.test(rulesText),
    false,
    'firestore.rules must NOT hardcode personal email exceptions'
  );
  assert.ok(
    rulesText.includes('allow read, write: if false;'),
    'firestore.rules must include global default-deny catch-all'
  );
  assert.ok(
    rulesText.includes('request.auth.token.email_verified == true') &&
      rulesText.includes('request.auth.token.isActive == true') &&
      rulesText.includes("request.auth.token.role in ['admin', 'staff', 'archivist']"),
    'firestore.rules must enforce email_verified, isActive, and role Custom Claims'
  );
  assert.ok(
    rulesText.includes('allow update, delete: if false;'),
    'activity_logs must prohibit updates and deletes'
  );
  assert.ok(
    storageRulesText.includes('allow read, write: if false;'),
    'storage.rules must deny all direct client Cloud Storage reads and writes'
  );

  for (const collectionPath of Object.keys(blueprint.firestore)) {
    const colName = collectionPath.split('/')[1];
    assert.ok(
      rulesText.includes(`match /${colName}/`),
      `firestore.rules must define explicit rules for blueprint collection /${colName}`
    );
  }
});

test('Firestore & Storage Rules Full Matrix (15 collections x 4 roles x get/list/create/update/delete)', async (t) => {
  const [firestoreUp, storageUp] = await Promise.all([
    isTcpPortOpen('127.0.0.1', 8080),
    isTcpPortOpen('127.0.0.1', 9199),
  ]);

  if (!firestoreUp || !storageUp) {
    t.skip(
      'Firestore Emulator (127.0.0.1:8080) Ø£Ùˆ Storage Emulator (127.0.0.1:9199) ØºÙŠØ± Ù‚ÙŠØ¯ Ø§Ù„ØªØ´ØºÙŠÙ„ ÙÙŠ Ù‡Ø°Ù‡ Ø§Ù„Ø¨ÙŠØ¦Ø©.'
    );
    return;
  }

  const cfg = fs.existsSync(CONFIG_PATH)
    ? (JSON.parse(fs.readFileSync(CONFIG_PATH, 'utf8')) as { projectId?: string })
    : {};
  const projectId = cfg.projectId || 'demo-al-ofoq-emulator';

  const testEnv: RulesTestEnvironment = await initializeTestEnvironment({
    projectId,
    firestore: {
      host: '127.0.0.1',
      port: 8080,
      rules: fs.readFileSync(FIRESTORE_RULES_PATH, 'utf8'),
    },
    storage: {
      host: '127.0.0.1',
      port: 9199,
      rules: fs.readFileSync(STORAGE_RULES_PATH, 'utf8'),
    },
  });

  t.after(async () => {
    await testEnv.cleanup();
  });

  await testEnv.clearFirestore();

  const now = new Date().toISOString();

  // Seed baseline valid documents across all collections bypassing rules
  await testEnv.withSecurityRulesDisabled(async (ctx) => {
    const db = ctx.firestore();
    await db.collection('platform_tenants').doc('office_a').set({
      tenantId: 'office_a',
      officeName: 'Ù…ÙƒØªØ¨ Ø£ Ù„Ù„Ø§Ø®ØªØ¨Ø§Ø±',
      status: 'active',
      createdAt: now,
      updatedAt: now,
    });
    await db.collection('platform_tenants').doc('office_b').set({
      tenantId: 'office_b',
      officeName: 'Ù…ÙƒØªØ¨ Ø¨ Ù„Ù„Ø§Ø®ØªØ¨Ø§Ø±',
      status: 'active',
      createdAt: now,
      updatedAt: now,
    });
    await db.collection('platform_user_directory').doc('adm-1').set({ uid: 'adm-1', tenantId: 'office_a' });
    await db.collection('platform_audit_logs').doc('pa-1').set({ action: 'TENANT_CREATE' });
    await db.collection('tenants/office_a/office_settings').doc('main').set({
      officeName: 'Ù…ÙƒØªØ¨ Ù…Ø­Ø§Ø³Ø¨Ø© ÙˆØ¶Ø±Ø§ÙŠØ¨',
      managerName: 'Ù…Ø¯ÙŠØ± Ø§Ù„Ù…ÙƒØªØ¨',
      allowManualBinderEntry: true,
      maxUploadSizeMb: 25,
      appEnv: 'staging',
      updatedAt: now,
      updatedBy: 'adm-1',
    });

    await db.collection('tenants/office_a/users').doc('adm-1').set({
      uid: 'adm-1',
      email: 'adm1@office.local',
      displayName: 'Ù…Ø¯ÙŠØ±',
      role: 'admin',
      isActive: true,
      createdAt: now,
      updatedAt: now,
    });
    await db.collection('tenants/office_a/users').doc('stf-1').set({
      uid: 'stf-1',
      email: 'stf1@office.local',
      displayName: 'Ù…ÙˆØ¸Ù',
      role: 'staff',
      isActive: true,
      createdAt: now,
      updatedAt: now,
    });
    await db.collection('tenants/office_a/users').doc('arc-1').set({
      uid: 'arc-1',
      email: 'arc1@office.local',
      displayName: 'Ø£Ø±Ø´ÙŠÙ',
      role: 'archivist',
      isActive: true,
      createdAt: now,
      updatedAt: now,
    });

    await db.collection('tenants/office_a/clients').doc('client-1').set({
      fullName: 'Ø¹Ù…ÙŠÙ„ ØªØ¬Ø±ÙŠØ¨ÙŠ Ø§ÙˆÙ„',
      phone: '01000000001',
      status: 'active',
      isDeleted: false,
      createdAt: now,
      updatedAt: now,
      createdBy: 'adm-1',
    });
    await db.collection('tenants/office_a/clients').doc('client-del').set({
      fullName: 'Ø¹Ù…ÙŠÙ„ Ù…Ø­Ø°ÙˆÙ',
      phone: '01000000002',
      status: 'active',
      isDeleted: true,
      createdAt: now,
      updatedAt: now,
      createdBy: 'adm-1',
    });

    await db.collection('tenants/office_a/companies').doc('comp-1').set({
      companyName: 'Ø´Ø±ÙƒØ© Ø§Ù„Ù†ÙˆØ± Ù„Ù„ØªÙˆØ±ÙŠØ¯Ø§Øª',
      status: 'active',
      isDeleted: false,
      createdAt: now,
      updatedAt: now,
      createdBy: 'adm-1',
    });

    await db.collection('tenants/office_a/client_company_links').doc('link-1').set({
      clientId: 'client-1',
      clientName: 'Ø¹Ù…ÙŠÙ„ ØªØ¬Ø±ÙŠØ¨ÙŠ Ø§ÙˆÙ„',
      companyId: 'comp-1',
      companyName: 'Ø´Ø±ÙƒØ© Ø§Ù„Ù†ÙˆØ± Ù„Ù„ØªÙˆØ±ÙŠØ¯Ø§Øª',
      relationshipRole: 'Ø§Ù„Ù…Ø¯ÙŠØ± Ø§Ù„Ù…Ø³Ø¤ÙˆÙ„',
      createdAt: now,
      createdBy: 'adm-1',
    });

    await db.collection('tenants/office_a/authorizations').doc('auth-1').set({
      principalName: 'Ø¹Ù…ÙŠÙ„ ØªØ¬Ø±ÙŠØ¨ÙŠ Ø§ÙˆÙ„',
      authorizationNumber: '1234/Ø£/2026',
      binderNumber: 'B-01',
      status: 'valid',
      pdfFileId: 'file-poa-1',
      pdfFileName: 'poa.pdf',
      isDeleted: false,
      createdAt: now,
      updatedAt: now,
      createdBy: 'adm-1',
    });

    await db.collection('tenants/office_a/documents').doc('doc-1').set({
      title: 'Ø¹Ù‚Ø¯ ØªØ£Ø³ÙŠØ³ Ø´Ø±ÙƒØ©',
      originalFileName: 'contract.pdf',
      category: 'company_contract',
      extension: 'pdf',
      fileId: 'file-doc-1',
      status: 'active',
      isDeleted: false,
      createdAt: now,
      updatedAt: now,
      createdBy: 'adm-1',
    });

    await db.collection('tenants/office_a/tax_cards').doc('tc-1').set({
      companyId: 'comp-1',
      companyName: 'Ø´Ø±ÙƒØ© Ø§Ù„Ù†ÙˆØ± Ù„Ù„ØªÙˆØ±ÙŠØ¯Ø§Øª',
      taxCardNumber: '100-200-300',
      status: 'active',
      isDeleted: false,
      createdAt: now,
      updatedAt: now,
      createdBy: 'adm-1',
    });

    await db.collection('tenants/office_a/tasks').doc('task-1').set({
      title: 'Ù…Ø±Ø§Ø¬Ø¹Ø© Ø§Ù„Ø¥Ù‚Ø±Ø§Ø± Ø§Ù„Ø¶Ø±ÙŠØ¨ÙŠ',
      dueDate: '2026-12-01',
      priority: 'high',
      status: 'pending',
      tags: ['tax'],
      isDeleted: false,
      createdAt: now,
      updatedAt: now,
      createdBy: 'adm-1',
    });

    await db.collection('tenants/office_a/binders').doc('binder-1').set({
      binderNumber: 'B-01',
      title: 'ÙƒÙ„Ø§Ø³Ø± Ø§Ù„Ø´Ø±ÙƒØ§Øª Ø§Ù„Ù…Ø³Ø§Ù‡Ù…Ø©',
      createdAt: now,
      createdBy: 'adm-1',
    });

    await db.collection('tenants/office_a/activity_logs').doc('log-1').set({
      actionType: 'CREATE',
      entityType: 'client',
      entityId: 'client-1',
      entityTitle: 'Ø¹Ù…ÙŠÙ„ ØªØ¬Ø±ÙŠØ¨ÙŠ Ø§ÙˆÙ„',
      actorUid: 'adm-1',
      actorName: 'Ù…Ø¯ÙŠØ±',
      summary: 'Ø¥Ù†Ø´Ø§Ø¡ Ø³Ø¬Ù„ Ø¹Ù…ÙŠÙ„',
      createdAt: now,
    });

    await db.collection('tenants/office_a/chat_conversations').doc('conv-private').set({
      type: 'direct',
      title: 'Ù…Ø­Ø§Ø¯Ø«Ø© Ø®Ø§ØµØ©',
      participantUids: ['adm-1', 'arc-1'],
      adminUids: ['adm-1'],
      allowedRoles: ['admin', 'archivist'],
      isDeleted: false,
      createdAt: now,
      updatedAt: now,
      createdBy: 'adm-1',
    });
    await db.collection('tenants/office_a/chat_conversations').doc('conv-staff').set({
      type: 'direct',
      title: 'Ù…Ø­Ø§Ø¯Ø«Ø© Ø§Ù„Ù…ÙˆØ¸Ù',
      participantUids: ['adm-1', 'stf-1'],
      adminUids: ['adm-1'],
      allowedRoles: ['admin', 'staff'],
      isDeleted: false,
      createdAt: now,
      updatedAt: now,
      createdBy: 'adm-1',
    });

    await db.collection('tenants/office_a/chat_messages').doc('msg-private').set({
      conversationId: 'conv-private',
      senderUid: 'adm-1',
      senderName: 'Ù…Ø¯ÙŠØ±',
      senderRole: 'admin',
      messageType: 'text',
      text: 'Ø±Ø³Ø§Ù„Ø© Ø®Ø§ØµØ©',
      deliveredToUids: ['adm-1', 'arc-1'],
      readByUids: ['adm-1'],
      isEdited: false,
      isDeleted: false,
      createdAt: now,
    });
    await db.collection('tenants/office_a/chat_messages').doc('msg-staff').set({
      conversationId: 'conv-staff',
      senderUid: 'adm-1',
      senderName: 'Ù…Ø¯ÙŠØ±',
      senderRole: 'admin',
      messageType: 'text',
      text: 'Ø±Ø³Ø§Ù„Ø© Ù„Ù„Ù…ÙˆØ¸Ù',
      deliveredToUids: ['adm-1', 'stf-1'],
      readByUids: ['adm-1'],
      isEdited: false,
      isDeleted: false,
      createdAt: now,
    });

    await db.collection('tenants/office_a/user_presence').doc('stf-1').set({
      uid: 'stf-1',
      displayName: 'Ù…ÙˆØ¸Ù',
      role: 'staff',
      status: 'online',
      lastActiveAt: now,
    });
    await db.collection('tenants/office_a/user_presence').doc('arc-1').set({
      uid: 'arc-1',
      displayName: 'Ø£Ø±Ø´ÙŠÙ',
      role: 'archivist',
      status: 'online',
      lastActiveAt: now,
    });

    await db.collection('tenants/office_a/_file_metadata').doc('f-1').set({
      fileId: 'f-1',
      storagePath: 'office_files/document/f-1.pdf',
    });
    await db.collection('_security_rate_limits').doc('rl-1').set({ count: 1 });
    await db.collection('tenants/office_a/_security_sessions').doc('sess-1').set({ uid: 'adm-1' });
  });

  const unauthCtx = testEnv.unauthenticatedContext();
  const unverifiedCtx = testEnv.authenticatedContext('unver', {
    email: 'unver@office.local',
    email_verified: false,
    tenantId: 'office_a',
    role: 'admin',
    isActive: true,
  });
  const disabledCtx = testEnv.authenticatedContext('dis-1', {
    email: 'dis@office.local',
    email_verified: true,
    tenantId: 'office_a',
    role: 'staff',
    isActive: false,
  });
  const adminCtx = testEnv.authenticatedContext('adm-1', {
    email: 'adm1@office.local',
    email_verified: true,
    tenantId: 'office_a',
    role: 'admin',
    isActive: true,
  });
  const staffCtx = testEnv.authenticatedContext('stf-1', {
    email: 'stf1@office.local',
    email_verified: true,
    tenantId: 'office_a',
    role: 'staff',
    isActive: true,
  });
  const archivistCtx = testEnv.authenticatedContext('arc-1', {
    email: 'arc1@office.local',
    email_verified: true,
    tenantId: 'office_a',
    role: 'archivist',
    isActive: true,
  });
  const testAcctCtx = testEnv.authenticatedContext('tst-1', {
    email: 'tst@office.local',
    email_verified: true,
    tenantId: 'office_a',
    role: 'staff',
    isActive: true,
    isTestAccount: true,
  });

  // =========================================================================
  // 1. CLIENTS (get / list / create / update / delete)
  // =========================================================================
  await assertFails(unauthCtx.firestore().collection('tenants/office_a/clients').doc('client-1').get());
  await assertFails(unauthCtx.firestore().collection('tenants/office_a/clients').where('isDeleted', '==', false).get());
  await assertFails(unverifiedCtx.firestore().collection('tenants/office_a/clients').doc('client-1').get());
  await assertFails(disabledCtx.firestore().collection('tenants/office_a/clients').doc('client-1').get());
  await assertFails(disabledCtx.firestore().collection('tenants/office_a/clients').where('isDeleted', '==', false).get());

  await assertSucceeds(adminCtx.firestore().collection('tenants/office_a/clients').doc('client-1').get());
  await assertSucceeds(adminCtx.firestore().collection('tenants/office_a/clients').doc('client-del').get());
  await assertSucceeds(adminCtx.firestore().collection('tenants/office_a/clients').get());
  await assertSucceeds(staffCtx.firestore().collection('tenants/office_a/clients').doc('client-1').get());
  await assertFails(staffCtx.firestore().collection('tenants/office_a/clients').doc('client-del').get());
  await assertSucceeds(staffCtx.firestore().collection('tenants/office_a/clients').where('isDeleted', '==', false).get());
  await assertFails(staffCtx.firestore().collection('tenants/office_a/clients').get()); // unfiltered includes deleted
  await assertSucceeds(archivistCtx.firestore().collection('tenants/office_a/clients').doc('client-1').get());
  await assertFails(archivistCtx.firestore().collection('tenants/office_a/clients').doc('client-del').get());
  await assertSucceeds(archivistCtx.firestore().collection('tenants/office_a/clients').where('isDeleted', '==', false).get());

  const makeClientPayload = (uid: string, name = 'Ø¹Ù…ÙŠÙ„ Ø¬Ø¯ÙŠØ¯') => ({
    fullName: name,
    phone: '01022223333',
    status: 'active',
    isDeleted: false,
    createdAt: now,
    updatedAt: now,
    createdBy: uid,
  });
  await assertSucceeds(adminCtx.firestore().collection('tenants/office_a/clients').doc('client-adm').set(makeClientPayload('adm-1')));
  await assertSucceeds(staffCtx.firestore().collection('tenants/office_a/clients').doc('client-stf').set(makeClientPayload('stf-1')));
  await assertFails(archivistCtx.firestore().collection('tenants/office_a/clients').doc('client-arc').set(makeClientPayload('arc-1')));
  await assertFails(unauthCtx.firestore().collection('tenants/office_a/clients').doc('client-u').set(makeClientPayload('u')));
  await assertFails(disabledCtx.firestore().collection('tenants/office_a/clients').doc('client-d').set(makeClientPayload('dis-1')));

  await assertSucceeds(staffCtx.firestore().collection('tenants/office_a/clients').doc('client-stf').update({ phone: '01099990000', updatedAt: now }));
  await assertFails(staffCtx.firestore().collection('tenants/office_a/clients').doc('client-1').update({ isDeleted: true, updatedAt: now })); // staff cannot soft-delete
  await assertFails(archivistCtx.firestore().collection('tenants/office_a/clients').doc('client-1').update({ phone: '01000009999', updatedAt: now }));
  await assertSucceeds(adminCtx.firestore().collection('tenants/office_a/clients').doc('client-adm').update({ isDeleted: true, updatedAt: now }));

  await assertFails(unauthCtx.firestore().collection('tenants/office_a/clients').doc('client-stf').delete());
  await assertFails(archivistCtx.firestore().collection('tenants/office_a/clients').doc('client-stf').delete());
  await assertFails(staffCtx.firestore().collection('tenants/office_a/clients').doc('client-stf').delete());
  await assertSucceeds(adminCtx.firestore().collection('tenants/office_a/clients').doc('client-adm').delete());

  // =========================================================================
  // 2. COMPANIES (get / list / create / update / delete)
  // =========================================================================
  await assertFails(unauthCtx.firestore().collection('tenants/office_a/companies').doc('comp-1').get());
  await assertFails(disabledCtx.firestore().collection('tenants/office_a/companies').doc('comp-1').get());
  await assertSucceeds(adminCtx.firestore().collection('tenants/office_a/companies').doc('comp-1').get());
  await assertSucceeds(adminCtx.firestore().collection('tenants/office_a/companies').get());
  await assertSucceeds(staffCtx.firestore().collection('tenants/office_a/companies').doc('comp-1').get());
  await assertSucceeds(staffCtx.firestore().collection('tenants/office_a/companies').where('isDeleted', '==', false).get());
  await assertSucceeds(archivistCtx.firestore().collection('tenants/office_a/companies').doc('comp-1').get());
  await assertSucceeds(archivistCtx.firestore().collection('tenants/office_a/companies').where('isDeleted', '==', false).get());

  const makeCompanyPayload = (uid: string) => ({
    companyName: 'Ø´Ø±ÙƒØ© Ø¬Ø¯ÙŠØ¯Ø© Ù„Ù„Ù…Ø±Ø§Ø¬Ø¹Ø©',
    status: 'active',
    isDeleted: false,
    createdAt: now,
    updatedAt: now,
    createdBy: uid,
  });
  await assertSucceeds(adminCtx.firestore().collection('tenants/office_a/companies').doc('comp-adm').set(makeCompanyPayload('adm-1')));
  await assertSucceeds(staffCtx.firestore().collection('tenants/office_a/companies').doc('comp-stf').set(makeCompanyPayload('stf-1')));
  await assertFails(archivistCtx.firestore().collection('tenants/office_a/companies').doc('comp-arc').set(makeCompanyPayload('arc-1')));
  await assertFails(unauthCtx.firestore().collection('tenants/office_a/companies').doc('comp-u').set(makeCompanyPayload('u')));

  await assertSucceeds(staffCtx.firestore().collection('tenants/office_a/companies').doc('comp-stf').update({ status: 'renewal', updatedAt: now }));
  await assertFails(staffCtx.firestore().collection('tenants/office_a/companies').doc('comp-stf').update({ isDeleted: true, updatedAt: now }));
  await assertFails(archivistCtx.firestore().collection('tenants/office_a/companies').doc('comp-1').update({ status: 'stopped', updatedAt: now }));
  await assertSucceeds(adminCtx.firestore().collection('tenants/office_a/companies').doc('comp-adm').update({ isDeleted: true, updatedAt: now }));

  await assertFails(archivistCtx.firestore().collection('tenants/office_a/companies').doc('comp-stf').delete());
  await assertFails(staffCtx.firestore().collection('tenants/office_a/companies').doc('comp-stf').delete());
  await assertSucceeds(adminCtx.firestore().collection('tenants/office_a/companies').doc('comp-adm').delete());

  // =========================================================================
  // 3. CLIENT_COMPANY_LINKS (get / list / create / update / delete)
  // =========================================================================
  await assertFails(unauthCtx.firestore().collection('tenants/office_a/client_company_links').doc('link-1').get());
  await assertFails(disabledCtx.firestore().collection('tenants/office_a/client_company_links').doc('link-1').get());
  await assertSucceeds(adminCtx.firestore().collection('tenants/office_a/client_company_links').doc('link-1').get());
  await assertSucceeds(adminCtx.firestore().collection('tenants/office_a/client_company_links').get());
  await assertSucceeds(staffCtx.firestore().collection('tenants/office_a/client_company_links').doc('link-1').get());
  await assertSucceeds(staffCtx.firestore().collection('tenants/office_a/client_company_links').get());
  await assertSucceeds(archivistCtx.firestore().collection('tenants/office_a/client_company_links').doc('link-1').get());
  await assertSucceeds(archivistCtx.firestore().collection('tenants/office_a/client_company_links').get());

  const makeLinkPayload = (uid: string) => ({
    clientId: 'client-1',
    clientName: 'Ø¹Ù…ÙŠÙ„ ØªØ¬Ø±ÙŠØ¨ÙŠ Ø§ÙˆÙ„',
    companyId: 'comp-1',
    companyName: 'Ø´Ø±ÙƒØ© Ø§Ù„Ù†ÙˆØ± Ù„Ù„ØªÙˆØ±ÙŠØ¯Ø§Øª',
    relationshipRole: 'Ø´Ø±ÙŠÙƒ',
    createdAt: now,
    createdBy: uid,
  });
  await assertSucceeds(adminCtx.firestore().collection('tenants/office_a/client_company_links').doc('link-adm').set(makeLinkPayload('adm-1')));
  await assertSucceeds(staffCtx.firestore().collection('tenants/office_a/client_company_links').doc('link-stf').set(makeLinkPayload('stf-1')));
  await assertFails(archivistCtx.firestore().collection('tenants/office_a/client_company_links').doc('link-arc').set(makeLinkPayload('arc-1')));
  await assertFails(unauthCtx.firestore().collection('tenants/office_a/client_company_links').doc('link-u').set(makeLinkPayload('u')));

  await assertSucceeds(staffCtx.firestore().collection('tenants/office_a/client_company_links').doc('link-stf').update({ relationshipRole: 'Ù…ÙÙˆØ¶' }));
  await assertSucceeds(adminCtx.firestore().collection('tenants/office_a/client_company_links').doc('link-adm').update({ relationshipRole: 'Ø±Ø¦ÙŠØ³ Ù…Ø¬Ù„Ø³ Ø¥Ø¯Ø§Ø±Ø©' }));
  await assertFails(archivistCtx.firestore().collection('tenants/office_a/client_company_links').doc('link-1').update({ relationshipRole: 'ØªØ¹Ø¯ÙŠÙ„' }));

  await assertFails(archivistCtx.firestore().collection('tenants/office_a/client_company_links').doc('link-1').delete());
  await assertFails(unauthCtx.firestore().collection('tenants/office_a/client_company_links').doc('link-1').delete());
  await assertSucceeds(staffCtx.firestore().collection('tenants/office_a/client_company_links').doc('link-stf').delete());
  await assertSucceeds(adminCtx.firestore().collection('tenants/office_a/client_company_links').doc('link-adm').delete());

  // =========================================================================
  // 4. AUTHORIZATIONS (get / list / create / update / delete)
  // =========================================================================
  await assertFails(unauthCtx.firestore().collection('tenants/office_a/authorizations').doc('auth-1').get());
  await assertSucceeds(adminCtx.firestore().collection('tenants/office_a/authorizations').doc('auth-1').get());
  await assertSucceeds(adminCtx.firestore().collection('tenants/office_a/authorizations').get());
  await assertSucceeds(staffCtx.firestore().collection('tenants/office_a/authorizations').doc('auth-1').get());
  await assertSucceeds(staffCtx.firestore().collection('tenants/office_a/authorizations').where('isDeleted', '==', false).get());
  await assertSucceeds(archivistCtx.firestore().collection('tenants/office_a/authorizations').doc('auth-1').get());
  await assertSucceeds(archivistCtx.firestore().collection('tenants/office_a/authorizations').where('isDeleted', '==', false).get());

  const makeAuthPayload = (uid: string) => ({
    principalName: 'Ø¹Ù…ÙŠÙ„ ØªØ¬Ø±ÙŠØ¨ÙŠ Ø§ÙˆÙ„',
    authorizationNumber: '555/Ø¨/2026',
    binderNumber: 'B-01',
    status: 'valid',
    pdfFileId: 'file-poa-x',
    pdfFileName: 'poa_x.pdf',
    isDeleted: false,
    createdAt: now,
    updatedAt: now,
    createdBy: uid,
  });
  await assertSucceeds(adminCtx.firestore().collection('tenants/office_a/authorizations').doc('auth-adm').set(makeAuthPayload('adm-1')));
  await assertSucceeds(staffCtx.firestore().collection('tenants/office_a/authorizations').doc('auth-stf').set(makeAuthPayload('stf-1')));
  await assertFails(archivistCtx.firestore().collection('tenants/office_a/authorizations').doc('auth-arc').set(makeAuthPayload('arc-1')));
  await assertFails(unauthCtx.firestore().collection('tenants/office_a/authorizations').doc('auth-u').set(makeAuthPayload('u')));

  await assertSucceeds(staffCtx.firestore().collection('tenants/office_a/authorizations').doc('auth-stf').update({ status: 'expired', updatedAt: now }));
  await assertFails(staffCtx.firestore().collection('tenants/office_a/authorizations').doc('auth-stf').update({ isDeleted: true, updatedAt: now }));
  await assertFails(archivistCtx.firestore().collection('tenants/office_a/authorizations').doc('auth-1').update({ status: 'revoked', updatedAt: now }));
  await assertSucceeds(adminCtx.firestore().collection('tenants/office_a/authorizations').doc('auth-adm').update({ isDeleted: true, updatedAt: now }));

  await assertFails(archivistCtx.firestore().collection('tenants/office_a/authorizations').doc('auth-stf').delete());
  await assertFails(staffCtx.firestore().collection('tenants/office_a/authorizations').doc('auth-stf').delete());
  await assertSucceeds(adminCtx.firestore().collection('tenants/office_a/authorizations').doc('auth-adm').delete());

  // =========================================================================
  // 5. DOCUMENTS (get / list / create / update / delete + reject fileDataUrl)
  // =========================================================================
  await assertFails(unauthCtx.firestore().collection('tenants/office_a/documents').doc('doc-1').get());
  await assertSucceeds(adminCtx.firestore().collection('tenants/office_a/documents').doc('doc-1').get());
  await assertSucceeds(adminCtx.firestore().collection('tenants/office_a/documents').get());
  await assertSucceeds(staffCtx.firestore().collection('tenants/office_a/documents').doc('doc-1').get());
  await assertSucceeds(staffCtx.firestore().collection('tenants/office_a/documents').where('isDeleted', '==', false).get());
  await assertSucceeds(archivistCtx.firestore().collection('tenants/office_a/documents').doc('doc-1').get());
  await assertSucceeds(archivistCtx.firestore().collection('tenants/office_a/documents').where('isDeleted', '==', false).get());

  const makeDocPayload = (uid: string) => ({
    title: 'Ø¥Ù‚Ø±Ø§Ø± Ø¶Ø±ÙŠØ¨ÙŠ',
    originalFileName: 'tax.pdf',
    category: 'tax_certificate',
    extension: 'pdf',
    fileId: 'file-doc-x',
    status: 'active',
    isDeleted: false,
    createdAt: now,
    updatedAt: now,
    createdBy: uid,
  });
  await assertSucceeds(adminCtx.firestore().collection('tenants/office_a/documents').doc('doc-adm').set(makeDocPayload('adm-1')));
  await assertSucceeds(staffCtx.firestore().collection('tenants/office_a/documents').doc('doc-stf').set(makeDocPayload('stf-1')));
  await assertSucceeds(
    staffCtx.firestore().collection('tenants/office_a/documents').doc('doc-webp').set({
      ...makeDocPayload('stf-1'),
      originalFileName: 'scan.webp',
      extension: 'webp',
    })
  );
  await assertSucceeds(
    staffCtx.firestore().collection('tenants/office_a/documents').doc('doc-csv').set({
      ...makeDocPayload('stf-1'),
      originalFileName: 'sheet.csv',
      extension: 'csv',
    })
  );
  await assertFails(archivistCtx.firestore().collection('tenants/office_a/documents').doc('doc-arc').set(makeDocPayload('arc-1')));
  await assertFails(
    staffCtx.firestore().collection('tenants/office_a/documents').doc('doc-bad').set({
      ...makeDocPayload('stf-1'),
      fileDataUrl: 'data:application/pdf;base64,AAA',
    })
  );

  await assertSucceeds(staffCtx.firestore().collection('tenants/office_a/documents').doc('doc-stf').update({ status: 'archived', updatedAt: now }));
  await assertFails(staffCtx.firestore().collection('tenants/office_a/documents').doc('doc-stf').update({ isDeleted: true, updatedAt: now }));
  await assertFails(archivistCtx.firestore().collection('tenants/office_a/documents').doc('doc-1').update({ status: 'archived', updatedAt: now }));
  await assertSucceeds(adminCtx.firestore().collection('tenants/office_a/documents').doc('doc-adm').update({ isDeleted: true, updatedAt: now }));

  await assertFails(archivistCtx.firestore().collection('tenants/office_a/documents').doc('doc-stf').delete());
  await assertFails(staffCtx.firestore().collection('tenants/office_a/documents').doc('doc-stf').delete());
  await assertSucceeds(adminCtx.firestore().collection('tenants/office_a/documents').doc('doc-adm').delete());

  // =========================================================================
  // 6. TAX_CARDS (get / list / create / update / delete)
  // =========================================================================
  await assertFails(unauthCtx.firestore().collection('tenants/office_a/tax_cards').doc('tc-1').get());
  await assertSucceeds(adminCtx.firestore().collection('tenants/office_a/tax_cards').doc('tc-1').get());
  await assertSucceeds(adminCtx.firestore().collection('tenants/office_a/tax_cards').get());
  await assertSucceeds(staffCtx.firestore().collection('tenants/office_a/tax_cards').doc('tc-1').get());
  await assertSucceeds(staffCtx.firestore().collection('tenants/office_a/tax_cards').where('isDeleted', '==', false).get());
  await assertSucceeds(archivistCtx.firestore().collection('tenants/office_a/tax_cards').doc('tc-1').get());
  await assertSucceeds(archivistCtx.firestore().collection('tenants/office_a/tax_cards').where('isDeleted', '==', false).get());

  const makeTaxCardPayload = (uid: string) => ({
    companyId: 'comp-1',
    companyName: 'Ø´Ø±ÙƒØ© Ø§Ù„Ù†ÙˆØ± Ù„Ù„ØªÙˆØ±ÙŠØ¯Ø§Øª',
    taxCardNumber: '400-500-600',
    status: 'active',
    isDeleted: false,
    createdAt: now,
    updatedAt: now,
    createdBy: uid,
  });
  await assertSucceeds(adminCtx.firestore().collection('tenants/office_a/tax_cards').doc('tc-adm').set(makeTaxCardPayload('adm-1')));
  await assertSucceeds(staffCtx.firestore().collection('tenants/office_a/tax_cards').doc('tc-stf').set(makeTaxCardPayload('stf-1')));
  await assertFails(archivistCtx.firestore().collection('tenants/office_a/tax_cards').doc('tc-arc').set(makeTaxCardPayload('arc-1')));

  await assertSucceeds(staffCtx.firestore().collection('tenants/office_a/tax_cards').doc('tc-stf').update({ status: 'renewal', updatedAt: now }));
  await assertFails(staffCtx.firestore().collection('tenants/office_a/tax_cards').doc('tc-stf').update({ isDeleted: true, updatedAt: now }));
  await assertFails(archivistCtx.firestore().collection('tenants/office_a/tax_cards').doc('tc-1').update({ status: 'expired', updatedAt: now }));
  await assertSucceeds(adminCtx.firestore().collection('tenants/office_a/tax_cards').doc('tc-adm').update({ isDeleted: true, updatedAt: now }));

  await assertFails(archivistCtx.firestore().collection('tenants/office_a/tax_cards').doc('tc-stf').delete());
  await assertFails(staffCtx.firestore().collection('tenants/office_a/tax_cards').doc('tc-stf').delete());
  await assertSucceeds(adminCtx.firestore().collection('tenants/office_a/tax_cards').doc('tc-adm').delete());

  // =========================================================================
  // 7. TASKS (get / list / create / update / delete)
  // =========================================================================
  await assertFails(unauthCtx.firestore().collection('tenants/office_a/tasks').doc('task-1').get());
  await assertSucceeds(adminCtx.firestore().collection('tenants/office_a/tasks').doc('task-1').get());
  await assertSucceeds(adminCtx.firestore().collection('tenants/office_a/tasks').get());
  await assertSucceeds(staffCtx.firestore().collection('tenants/office_a/tasks').doc('task-1').get());
  await assertSucceeds(staffCtx.firestore().collection('tenants/office_a/tasks').where('isDeleted', '==', false).get());
  await assertSucceeds(archivistCtx.firestore().collection('tenants/office_a/tasks').doc('task-1').get());
  await assertSucceeds(archivistCtx.firestore().collection('tenants/office_a/tasks').where('isDeleted', '==', false).get());

  const makeTaskPayload = (uid: string) => ({
    title: 'Ù…ØªØ§Ø¨Ø¹Ø© Ù…Ø£Ù…ÙˆØ±ÙŠØ© Ø§Ù„Ø¶Ø±Ø§Ø¦Ø¨',
    dueDate: '2026-12-15',
    priority: 'urgent',
    status: 'pending',
    tags: ['urgent', 'follow_up'],
    isDeleted: false,
    createdAt: now,
    updatedAt: now,
    createdBy: uid,
  });
  await assertSucceeds(adminCtx.firestore().collection('tenants/office_a/tasks').doc('task-adm').set(makeTaskPayload('adm-1')));
  await assertSucceeds(staffCtx.firestore().collection('tenants/office_a/tasks').doc('task-stf').set(makeTaskPayload('stf-1')));
  await assertFails(archivistCtx.firestore().collection('tenants/office_a/tasks').doc('task-arc').set(makeTaskPayload('arc-1')));

  await assertSucceeds(staffCtx.firestore().collection('tenants/office_a/tasks').doc('task-stf').update({ status: 'completed', updatedAt: now }));
  await assertFails(staffCtx.firestore().collection('tenants/office_a/tasks').doc('task-stf').update({ isDeleted: true, updatedAt: now }));
  await assertFails(archivistCtx.firestore().collection('tenants/office_a/tasks').doc('task-1').update({ status: 'completed', updatedAt: now }));
  await assertSucceeds(adminCtx.firestore().collection('tenants/office_a/tasks').doc('task-adm').update({ isDeleted: true, updatedAt: now }));

  await assertFails(archivistCtx.firestore().collection('tenants/office_a/tasks').doc('task-stf').delete());
  await assertFails(staffCtx.firestore().collection('tenants/office_a/tasks').doc('task-stf').delete());
  await assertSucceeds(adminCtx.firestore().collection('tenants/office_a/tasks').doc('task-adm').delete());

  // =========================================================================
  // 8. BINDERS (get / list / create / update / delete)
  // =========================================================================
  await assertFails(unauthCtx.firestore().collection('tenants/office_a/binders').doc('binder-1').get());
  await assertSucceeds(adminCtx.firestore().collection('tenants/office_a/binders').doc('binder-1').get());
  await assertSucceeds(adminCtx.firestore().collection('tenants/office_a/binders').get());
  await assertSucceeds(staffCtx.firestore().collection('tenants/office_a/binders').doc('binder-1').get());
  await assertSucceeds(staffCtx.firestore().collection('tenants/office_a/binders').get());
  await assertSucceeds(archivistCtx.firestore().collection('tenants/office_a/binders').doc('binder-1').get());
  await assertSucceeds(archivistCtx.firestore().collection('tenants/office_a/binders').get());

  const makeBinderPayload = (uid: string) => ({
    binderNumber: 'B-99',
    title: 'ÙƒÙ„Ø§Ø³Ø± Ù…Ø®ØµØµØ© Ù„Ù„Ø§Ø®ØªØ¨Ø§Ø±',
    createdAt: now,
    createdBy: uid,
  });
  await assertSucceeds(adminCtx.firestore().collection('tenants/office_a/binders').doc('binder-adm').set(makeBinderPayload('adm-1')));
  await assertSucceeds(staffCtx.firestore().collection('tenants/office_a/binders').doc('binder-stf').set(makeBinderPayload('stf-1')));
  await assertFails(archivistCtx.firestore().collection('tenants/office_a/binders').doc('binder-arc').set(makeBinderPayload('arc-1')));

  await assertSucceeds(staffCtx.firestore().collection('tenants/office_a/binders').doc('binder-stf').update({ title: 'ÙƒÙ„Ø§Ø³Ø± Ù…Ø­Ø¯Ø«Ø©' }));
  await assertSucceeds(adminCtx.firestore().collection('tenants/office_a/binders').doc('binder-adm').update({ title: 'ÙƒÙ„Ø§Ø³Ø± Ø§Ù„Ù…Ø¯ÙŠØ±' }));
  await assertFails(archivistCtx.firestore().collection('tenants/office_a/binders').doc('binder-1').update({ title: 'ØªØ¹Ø¯ÙŠÙ„' }));

  await assertFails(archivistCtx.firestore().collection('tenants/office_a/binders').doc('binder-stf').delete());
  await assertFails(staffCtx.firestore().collection('tenants/office_a/binders').doc('binder-stf').delete());
  await assertSucceeds(adminCtx.firestore().collection('tenants/office_a/binders').doc('binder-adm').delete());

  // =========================================================================
  // 9. USERS (PII isolation + self-escalation block + Admin CRUD)
  // =========================================================================
  await assertFails(unauthCtx.firestore().collection('tenants/office_a/users').doc('stf-1').get());
  await assertSucceeds(adminCtx.firestore().collection('tenants/office_a/users').doc('stf-1').get());
  await assertSucceeds(adminCtx.firestore().collection('tenants/office_a/users').get());
  await assertSucceeds(staffCtx.firestore().collection('tenants/office_a/users').doc('stf-1').get());
  await assertFails(staffCtx.firestore().collection('tenants/office_a/users').doc('adm-1').get());
  await assertSucceeds(staffCtx.firestore().collection('tenants/office_a/users').where('uid', '==', 'stf-1').get());
  await assertFails(staffCtx.firestore().collection('tenants/office_a/users').get());
  await assertSucceeds(archivistCtx.firestore().collection('tenants/office_a/users').doc('arc-1').get());
  await assertFails(archivistCtx.firestore().collection('tenants/office_a/users').doc('adm-1').get());
  await assertSucceeds(archivistCtx.firestore().collection('tenants/office_a/users').where('uid', '==', 'arc-1').get());
  await assertFails(archivistCtx.firestore().collection('tenants/office_a/users').get());

  const makeUserPayload = (uid: string) => ({
    uid,
    email: `${uid}@office.local`,
    displayName: 'Ø­Ø³Ø§Ø¨ Ø¬Ø¯ÙŠØ¯',
    role: 'staff',
    isActive: true,
    createdAt: now,
    updatedAt: now,
  });
  await assertSucceeds(adminCtx.firestore().collection('tenants/office_a/users').doc('usr-temp').set(makeUserPayload('usr-temp')));
  await assertFails(staffCtx.firestore().collection('tenants/office_a/users').doc('usr-stf').set(makeUserPayload('usr-stf')));
  await assertFails(archivistCtx.firestore().collection('tenants/office_a/users').doc('usr-arc').set(makeUserPayload('usr-arc')));

  await assertSucceeds(adminCtx.firestore().collection('tenants/office_a/users').doc('usr-temp').update({ displayName: 'Ø§Ø³Ù… Ù…Ø­Ø¯Ø«', updatedAt: now }));
  await assertFails(staffCtx.firestore().collection('tenants/office_a/users').doc('stf-1').update({ role: 'admin', canManageUsers: true }));
  await assertFails(archivistCtx.firestore().collection('tenants/office_a/users').doc('arc-1').update({ displayName: 'ØªØ¹Ø¯ÙŠÙ„' }));

  await assertFails(staffCtx.firestore().collection('tenants/office_a/users').doc('usr-temp').delete());
  await assertFails(archivistCtx.firestore().collection('tenants/office_a/users').doc('usr-temp').delete());
  await assertFails(adminCtx.firestore().collection('tenants/office_a/users').doc('adm-1').delete()); // cannot delete self
  await assertSucceeds(adminCtx.firestore().collection('tenants/office_a/users').doc('usr-temp').delete());

  // =========================================================================
  // 10. ACTIVITY_LOGS (Admin read/create only, all update/delete denied)
  // =========================================================================
  await assertFails(unauthCtx.firestore().collection('tenants/office_a/activity_logs').doc('log-1').get());
  await assertSucceeds(adminCtx.firestore().collection('tenants/office_a/activity_logs').doc('log-1').get());
  await assertSucceeds(adminCtx.firestore().collection('tenants/office_a/activity_logs').get());
  await assertFails(staffCtx.firestore().collection('tenants/office_a/activity_logs').doc('log-1').get());
  await assertFails(staffCtx.firestore().collection('tenants/office_a/activity_logs').get());
  await assertFails(archivistCtx.firestore().collection('tenants/office_a/activity_logs').doc('log-1').get());
  await assertFails(archivistCtx.firestore().collection('tenants/office_a/activity_logs').get());

  const makeLogPayload = (uid: string) => ({
    actionType: 'CREATE',
    entityType: 'client',
    entityId: 'client-1',
    entityTitle: 'Ø¹Ù…ÙŠÙ„ ØªØ¬Ø±ÙŠØ¨ÙŠ Ø§ÙˆÙ„',
    actorUid: uid,
    actorName: 'Ù…Ø³ØªØ®Ø¯Ù…',
    summary: 'ØªØ³Ø¬ÙŠÙ„ Ù†Ø´Ø§Ø· Ø§Ø®ØªØ¨Ø§Ø±ÙŠ',
    createdAt: now,
  });
  await assertSucceeds(adminCtx.firestore().collection('tenants/office_a/activity_logs').doc('log-adm').set(makeLogPayload('adm-1')));
  await assertSucceeds(staffCtx.firestore().collection('tenants/office_a/activity_logs').doc('log-stf').set(makeLogPayload('stf-1')));
  await assertSucceeds(archivistCtx.firestore().collection('tenants/office_a/activity_logs').doc('log-arc').set(makeLogPayload('arc-1')));
  await assertFails(staffCtx.firestore().collection('tenants/office_a/activity_logs').doc('log-spoof').set(makeLogPayload('adm-1')));
  await assertFails(unauthCtx.firestore().collection('tenants/office_a/activity_logs').doc('log-u').set(makeLogPayload('u')));

  await assertFails(adminCtx.firestore().collection('tenants/office_a/activity_logs').doc('log-1').update({ summary: 'ØªÙ„Ø§Ø¹Ø¨' }));
  await assertFails(staffCtx.firestore().collection('tenants/office_a/activity_logs').doc('log-1').update({ summary: 'ØªÙ„Ø§Ø¹Ø¨' }));
  await assertFails(archivistCtx.firestore().collection('tenants/office_a/activity_logs').doc('log-1').update({ summary: 'ØªÙ„Ø§Ø¹Ø¨' }));

  await assertFails(adminCtx.firestore().collection('tenants/office_a/activity_logs').doc('log-1').delete());
  await assertFails(staffCtx.firestore().collection('tenants/office_a/activity_logs').doc('log-1').delete());
  await assertFails(archivistCtx.firestore().collection('tenants/office_a/activity_logs').doc('log-1').delete());

  // =========================================================================
  // 11. OFFICE_SETTINGS (Read all members, Write Admin only, Delete false)
  // =========================================================================
  await assertFails(unauthCtx.firestore().collection('tenants/office_a/office_settings').doc('main').get());
  await assertSucceeds(adminCtx.firestore().collection('tenants/office_a/office_settings').doc('main').get());
  await assertSucceeds(adminCtx.firestore().collection('tenants/office_a/office_settings').get());
  await assertSucceeds(staffCtx.firestore().collection('tenants/office_a/office_settings').doc('main').get());
  await assertSucceeds(staffCtx.firestore().collection('tenants/office_a/office_settings').get());
  await assertSucceeds(archivistCtx.firestore().collection('tenants/office_a/office_settings').doc('main').get());
  await assertSucceeds(archivistCtx.firestore().collection('tenants/office_a/office_settings').get());

  const makeSettingsPayload = () => ({
    officeName: 'Ù…ÙƒØªØ¨ Ù…Ø­Ø§Ø³Ø¨Ø© ÙˆØ¶Ø±Ø§ÙŠØ¨',
    managerName: 'Ù…Ø¯ÙŠØ± Ø§Ù„Ù…ÙƒØªØ¨',
    allowManualBinderEntry: true,
    maxUploadSizeMb: 25,
    appEnv: 'staging',
    updatedAt: now,
    updatedBy: 'adm-1',
  });
  await assertSucceeds(adminCtx.firestore().collection('tenants/office_a/office_settings').doc('secondary').set(makeSettingsPayload()));
  await assertFails(staffCtx.firestore().collection('tenants/office_a/office_settings').doc('secondary2').set(makeSettingsPayload()));
  await assertFails(archivistCtx.firestore().collection('tenants/office_a/office_settings').doc('secondary3').set(makeSettingsPayload()));

  await assertSucceeds(adminCtx.firestore().collection('tenants/office_a/office_settings').doc('secondary').update({ maxUploadSizeMb: 20, updatedAt: now }));
  await assertFails(staffCtx.firestore().collection('tenants/office_a/office_settings').doc('main').update({ maxUploadSizeMb: 50, updatedAt: now }));
  await assertFails(archivistCtx.firestore().collection('tenants/office_a/office_settings').doc('main').update({ maxUploadSizeMb: 50, updatedAt: now }));

  // Runtime branding override: admin-only, strict shape, SVG never allowed.
  const makeBrandingPayload = () => ({
    ...makeSettingsPayload(),
    branding: {
      officialName: 'Ù…ÙƒØªØ¨ Ø§Ù„Ø£ÙÙ‚ Ù„Ù„Ù…Ø­Ø§Ø³Ø¨Ø© ÙˆØ§Ù„Ø¶Ø±Ø§Ø¦Ø¨',
      colors: { navy: '#123B31', gold: '#C08A2E' },
      logoFileId: 'logo_123_abc',
      logoExtension: 'png',
      logoMimeType: 'image/png',
      logoSizeBytes: 123456,
      logoUpdatedAt: now,
      logoUpdatedBy: 'adm-1',
    },
  });
  await assertSucceeds(adminCtx.firestore().collection('tenants/office_a/office_settings').doc('branding-ok').set(makeBrandingPayload()));
  await assertFails(staffCtx.firestore().collection('tenants/office_a/office_settings').doc('branding-staff').set(makeBrandingPayload()));
  await assertFails(archivistCtx.firestore().collection('tenants/office_a/office_settings').doc('branding-arch').set(makeBrandingPayload()));
  await assertFails(adminCtx.firestore().collection('tenants/office_a/office_settings').doc('branding-svg').set({
    ...makeSettingsPayload(),
    branding: { logoFileId: 'logo_svg', logoExtension: 'svg', logoMimeType: 'image/svg+xml' },
  }));
  await assertFails(adminCtx.firestore().collection('tenants/office_a/office_settings').doc('branding-bad-key').set({
    ...makeSettingsPayload(),
    branding: { colors: { unknownColor: '#123456' } },
  }));
  await assertFails(adminCtx.firestore().collection('tenants/office_a/office_settings').doc('branding-huge').set({
    ...makeSettingsPayload(),
    branding: { logoFileId: 'logo_big', logoExtension: 'png', logoMimeType: 'image/png', logoSizeBytes: 99 * 1024 * 1024 },
  }));

  await assertFails(adminCtx.firestore().collection('tenants/office_a/office_settings').doc('secondary').delete());
  await assertFails(staffCtx.firestore().collection('tenants/office_a/office_settings').doc('secondary').delete());
  await assertFails(archivistCtx.firestore().collection('tenants/office_a/office_settings').doc('secondary').delete());

  // =========================================================================
  // 12. CHAT_CONVERSATIONS (Participant isolation + Group restriction + Delete Admin)
  // =========================================================================
  await assertFails(unauthCtx.firestore().collection('tenants/office_a/chat_conversations').doc('conv-private').get());
  await assertSucceeds(adminCtx.firestore().collection('tenants/office_a/chat_conversations').doc('conv-private').get());
  await assertSucceeds(adminCtx.firestore().collection('tenants/office_a/chat_conversations').get());
  await assertFails(staffCtx.firestore().collection('tenants/office_a/chat_conversations').doc('conv-private').get()); // non-member denied
  await assertSucceeds(staffCtx.firestore().collection('tenants/office_a/chat_conversations').doc('conv-staff').get()); // member allowed
  await assertFails(staffCtx.firestore().collection('tenants/office_a/chat_conversations').get()); // unfiltered denied for non-admin
  await assertSucceeds(
    staffCtx.firestore().collection('tenants/office_a/chat_conversations').where('participantUids', 'array-contains', 'stf-1').get()
  );
  await assertSucceeds(archivistCtx.firestore().collection('tenants/office_a/chat_conversations').doc('conv-private').get());
  await assertFails(archivistCtx.firestore().collection('tenants/office_a/chat_conversations').doc('conv-staff').get());
  await assertSucceeds(
    archivistCtx.firestore().collection('tenants/office_a/chat_conversations').where('participantUids', 'array-contains', 'arc-1').get()
  );

  await assertSucceeds(
    adminCtx.firestore().collection('tenants/office_a/chat_conversations').doc('conv-grp-adm').set({
      type: 'group',
      title: 'Ù…Ø¬Ù…ÙˆØ¹Ø© Ø§Ù„Ø¹Ù…Ù„',
      participantUids: ['adm-1', 'stf-1'],
      adminUids: ['adm-1'],
      allowedRoles: ['admin', 'staff'],
      isDeleted: false,
      createdAt: now,
      updatedAt: now,
      createdBy: 'adm-1',
    })
  );
  await assertSucceeds(
    staffCtx.firestore().collection('tenants/office_a/chat_conversations').doc('conv-grp-stf').set({
      type: 'group',
      title: 'Ù…Ø¬Ù…ÙˆØ¹Ø© Ø§Ù„Ù…ÙˆØ¸Ù',
      participantUids: ['stf-1', 'adm-1'],
      adminUids: ['stf-1'],
      allowedRoles: ['admin', 'staff'],
      isDeleted: false,
      createdAt: now,
      updatedAt: now,
      createdBy: 'stf-1',
    })
  );
  await assertFails(
    archivistCtx.firestore().collection('tenants/office_a/chat_conversations').doc('conv-grp-arc').set({
      type: 'group',
      title: 'Ù…Ø­Ø§ÙˆÙ„Ø© Ù…Ø¬Ù…ÙˆØ¹Ø© Ø£Ø±Ø´ÙŠÙ',
      participantUids: ['arc-1', 'adm-1'],
      adminUids: ['arc-1'],
      allowedRoles: ['admin', 'archivist'],
      isDeleted: false,
      createdAt: now,
      updatedAt: now,
      createdBy: 'arc-1',
    })
  ); // archivist cannot create group chat
  await assertSucceeds(
    archivistCtx.firestore().collection('tenants/office_a/chat_conversations').doc('conv-dir-arc').set({
      type: 'direct',
      title: 'Ù…Ø­Ø§Ø¯Ø«Ø© Ù…Ø¨Ø§Ø´Ø±Ø© Ø£Ø±Ø´ÙŠÙ',
      participantUids: ['arc-1', 'adm-1'],
      adminUids: ['arc-1'],
      allowedRoles: ['admin', 'archivist'],
      isDeleted: false,
      createdAt: now,
      updatedAt: now,
      createdBy: 'arc-1',
    })
  );

  await assertSucceeds(staffCtx.firestore().collection('tenants/office_a/chat_conversations').doc('conv-staff').update({ lastMessageText: 'Ø£Ù‡Ù„Ø§Ù‹', updatedAt: now }));
  await assertFails(staffCtx.firestore().collection('tenants/office_a/chat_conversations').doc('conv-private').update({ lastMessageText: 'ØªØ·ÙÙ„', updatedAt: now }));
  await assertFails(staffCtx.firestore().collection('tenants/office_a/chat_conversations').doc('conv-staff').update({ isDeleted: true, updatedAt: now }));
  // Regular participant cannot mutate membership, adminUids, allowedRoles, or title
  await assertFails(
    staffCtx.firestore().collection('tenants/office_a/chat_conversations').doc('conv-staff').update({
      participantUids: ['adm-1', 'stf-1', 'arc-1'],
      updatedAt: now,
    })
  );
  await assertFails(
    staffCtx.firestore().collection('tenants/office_a/chat_conversations').doc('conv-staff').update({
      adminUids: ['adm-1', 'stf-1'],
      updatedAt: now,
    })
  );
  await assertFails(
    staffCtx.firestore().collection('tenants/office_a/chat_conversations').doc('conv-staff').update({
      allowedRoles: ['admin', 'staff', 'archivist'],
      updatedAt: now,
    })
  );
  // Archivist cannot elevate chat settings even if present in adminUids
  await assertFails(
    archivistCtx.firestore().collection('tenants/office_a/chat_conversations').doc('conv-dir-arc').update({
      allowedRoles: ['admin', 'staff', 'archivist'],
      updatedAt: now,
    })
  );
  // Staff group admin CAN manage allowedRoles/participants on their own group, but cannot change adminUids or isDeleted
  await assertSucceeds(
    staffCtx.firestore().collection('tenants/office_a/chat_conversations').doc('conv-grp-stf').update({
      allowedRoles: ['admin', 'staff', 'archivist'],
      updatedAt: now,
    })
  );
  await assertSucceeds(archivistCtx.firestore().collection('tenants/office_a/chat_conversations').doc('conv-private').update({ lastMessageText: 'ØªÙ…', updatedAt: now }));
  await assertSucceeds(adminCtx.firestore().collection('tenants/office_a/chat_conversations').doc('conv-grp-adm').update({ isDeleted: true, updatedAt: now }));

  await assertFails(staffCtx.firestore().collection('tenants/office_a/chat_conversations').doc('conv-grp-stf').delete());
  await assertFails(archivistCtx.firestore().collection('tenants/office_a/chat_conversations').doc('conv-dir-arc').delete());
  await assertSucceeds(adminCtx.firestore().collection('tenants/office_a/chat_conversations').doc('conv-grp-adm').delete());

  // =========================================================================
  // 13. CHAT_MESSAGES (Parent membership + deliveredToUids list guard)
  // =========================================================================
  await assertFails(unauthCtx.firestore().collection('tenants/office_a/chat_messages').doc('msg-private').get());
  await assertSucceeds(adminCtx.firestore().collection('tenants/office_a/chat_messages').doc('msg-private').get());
  await assertSucceeds(adminCtx.firestore().collection('tenants/office_a/chat_messages').get());
  await assertFails(staffCtx.firestore().collection('tenants/office_a/chat_messages').doc('msg-private').get());
  await assertSucceeds(staffCtx.firestore().collection('tenants/office_a/chat_messages').doc('msg-staff').get());
  await assertFails(staffCtx.firestore().collection('tenants/office_a/chat_messages').where('conversationId', '==', 'conv-staff').get()); // missing deliveredToUids filter
  await assertSucceeds(
    staffCtx
      .firestore()
      .collection('tenants/office_a/chat_messages')
      .where('conversationId', '==', 'conv-staff')
      .where('deliveredToUids', 'array-contains', 'stf-1')
      .get()
  );
  await assertSucceeds(archivistCtx.firestore().collection('tenants/office_a/chat_messages').doc('msg-private').get());
  await assertSucceeds(
    archivistCtx
      .firestore()
      .collection('tenants/office_a/chat_messages')
      .where('conversationId', '==', 'conv-private')
      .where('deliveredToUids', 'array-contains', 'arc-1')
      .get()
  );

  await assertSucceeds(
    adminCtx.firestore().collection('tenants/office_a/chat_messages').doc('msg-adm-new').set({
      conversationId: 'conv-staff',
      senderUid: 'adm-1',
      senderName: 'Ù…Ø¯ÙŠØ±',
      senderRole: 'admin',
      messageType: 'text',
      text: 'Ø±Ø³Ø§Ù„Ø© Ù…Ù† Ø§Ù„Ù…Ø¯ÙŠØ±',
      deliveredToUids: ['adm-1', 'stf-1'],
      readByUids: ['adm-1'],
      isEdited: false,
      isDeleted: false,
      createdAt: now,
    })
  );
  await assertSucceeds(
    staffCtx.firestore().collection('tenants/office_a/chat_messages').doc('msg-stf-new').set({
      conversationId: 'conv-staff',
      senderUid: 'stf-1',
      senderName: 'Ù…ÙˆØ¸Ù',
      senderRole: 'staff',
      messageType: 'text',
      text: 'Ø±Ø¯ Ø§Ù„Ù…ÙˆØ¸Ù',
      deliveredToUids: ['adm-1', 'stf-1'],
      readByUids: ['stf-1'],
      isEdited: false,
      isDeleted: false,
      createdAt: now,
    })
  );
  await assertFails(
    staffCtx.firestore().collection('tenants/office_a/chat_messages').doc('msg-stf-intrude').set({
      conversationId: 'conv-private',
      senderUid: 'stf-1',
      senderName: 'Ù…ÙˆØ¸Ù',
      senderRole: 'staff',
      messageType: 'text',
      text: 'Ù…Ø­Ø§ÙˆÙ„Ø© ØªØ·ÙÙ„',
      deliveredToUids: ['stf-1'],
      readByUids: ['stf-1'],
      isEdited: false,
      isDeleted: false,
      createdAt: now,
    })
  );
  await assertSucceeds(
    archivistCtx.firestore().collection('tenants/office_a/chat_messages').doc('msg-arc-new').set({
      conversationId: 'conv-private',
      senderUid: 'arc-1',
      senderName: 'Ø£Ø±Ø´ÙŠÙ',
      senderRole: 'archivist',
      messageType: 'text',
      text: 'Ø±Ø¯ Ø§Ù„Ø£Ø±Ø´ÙŠÙ',
      deliveredToUids: ['adm-1', 'arc-1'],
      readByUids: ['arc-1'],
      isEdited: false,
      isDeleted: false,
      createdAt: now,
    })
  );

  await assertSucceeds(
    staffCtx.firestore().collection('tenants/office_a/chat_messages').doc('msg-staff').update({
      readByUids: ['adm-1', 'stf-1'],
    })
  );
  await assertFails(
    staffCtx.firestore().collection('tenants/office_a/chat_messages').doc('msg-private').update({
      readByUids: ['adm-1', 'arc-1', 'stf-1'],
    })
  );
  await assertSucceeds(
    archivistCtx.firestore().collection('tenants/office_a/chat_messages').doc('msg-arc-new').update({
      text: 'Ø±Ø¯ Ø§Ù„Ø£Ø±Ø´ÙŠÙ Ø§Ù„Ù…Ø¹Ø¯Ù„',
      isEdited: true,
    })
  );
  await assertSucceeds(
    adminCtx.firestore().collection('tenants/office_a/chat_messages').doc('msg-adm-new').update({
      isDeleted: true,
    })
  );
  // Group admin (stf-1 in conv-grp-stf.adminUids) can soft-delete another user's message; non-group-admin staff cannot
  await testEnv.withSecurityRulesDisabled(async (ctx) => {
    await ctx.firestore().collection('tenants/office_a/chat_messages').doc('msg-grp-adm').set({
      conversationId: 'conv-grp-stf',
      senderUid: 'adm-1',
      senderName: 'Ù…Ø¯ÙŠØ±',
      senderRole: 'admin',
      messageType: 'text',
      text: 'Ø±Ø³Ø§Ù„Ø© ÙÙŠ Ù…Ø¬Ù…ÙˆØ¹Ø© Ø§Ù„Ù…ÙˆØ¸Ù',
      deliveredToUids: ['adm-1', 'stf-1'],
      readByUids: ['adm-1'],
      isEdited: false,
      isDeleted: false,
      createdAt: now,
    });
  });
  await assertSucceeds(
    staffCtx.firestore().collection('tenants/office_a/chat_messages').doc('msg-grp-adm').update({
      isDeleted: true,
      deletedAt: now,
      deletedByName: 'Ù…ÙˆØ¸Ù',
      text: 'ØªÙ… Ø­Ø°Ù Ù‡Ø°Ù‡ Ø§Ù„Ø±Ø³Ø§Ù„Ø©',
      fileId: '',
      fileName: '',
      fileExtension: '',
      fileMimeType: '',
      fileSizeBytes: 0,
      voiceDurationSec: 0,
    })
  );
  await assertFails(
    staffCtx.firestore().collection('tenants/office_a/chat_messages').doc('msg-adm-new').update({
      isDeleted: true,
      deletedAt: now,
      deletedByName: 'Ù…ÙˆØ¸Ù',
      text: 'ØªÙ… Ø­Ø°Ù Ù‡Ø°Ù‡ Ø§Ù„Ø±Ø³Ø§Ù„Ø©',
    })
  );

  await assertFails(staffCtx.firestore().collection('tenants/office_a/chat_messages').doc('msg-stf-new').delete());
  await assertFails(archivistCtx.firestore().collection('tenants/office_a/chat_messages').doc('msg-arc-new').delete());
  await assertSucceeds(adminCtx.firestore().collection('tenants/office_a/chat_messages').doc('msg-adm-new').delete());

  // =========================================================================
  // 14. USER_PRESENCE (Member read, self or admin create/update, Admin delete)
  // =========================================================================
  await assertFails(unauthCtx.firestore().collection('tenants/office_a/user_presence').doc('stf-1').get());
  await assertSucceeds(adminCtx.firestore().collection('tenants/office_a/user_presence').doc('stf-1').get());
  await assertSucceeds(adminCtx.firestore().collection('tenants/office_a/user_presence').get());
  await assertSucceeds(staffCtx.firestore().collection('tenants/office_a/user_presence').doc('arc-1').get());
  await assertSucceeds(staffCtx.firestore().collection('tenants/office_a/user_presence').get());
  await assertSucceeds(archivistCtx.firestore().collection('tenants/office_a/user_presence').doc('stf-1').get());
  await assertSucceeds(archivistCtx.firestore().collection('tenants/office_a/user_presence').get());

  await assertSucceeds(
    adminCtx.firestore().collection('tenants/office_a/user_presence').doc('adm-1').set({
      uid: 'adm-1',
      displayName: 'Ù…Ø¯ÙŠØ±',
      role: 'admin',
      status: 'online',
      lastActiveAt: now,
    })
  );
  await assertSucceeds(
    staffCtx.firestore().collection('tenants/office_a/user_presence').doc('stf-1').update({
      status: 'away',
      lastActiveAt: now,
    })
  );
  await assertFails(
    staffCtx.firestore().collection('tenants/office_a/user_presence').doc('arc-1').update({
      status: 'offline',
      lastActiveAt: now,
    })
  ); // cannot update other user's presence
  await assertSucceeds(
    archivistCtx.firestore().collection('tenants/office_a/user_presence').doc('arc-1').update({
      status: 'away',
      lastActiveAt: now,
    })
  );

  await assertFails(staffCtx.firestore().collection('tenants/office_a/user_presence').doc('stf-1').delete());
  await assertFails(archivistCtx.firestore().collection('tenants/office_a/user_presence').doc('arc-1').delete());
  await assertSucceeds(adminCtx.firestore().collection('tenants/office_a/user_presence').doc('adm-1').delete());

  // =========================================================================
  // 15. PRIVATE / UNKNOWN COLLECTIONS (_file_metadata, _security_*, unknown)
  // =========================================================================
  for (const ctx of [unauthCtx, adminCtx, staffCtx, archivistCtx]) {
    await assertFails(ctx.firestore().collection('tenants/office_a/_file_metadata').doc('f-1').get());
    await assertFails(ctx.firestore().collection('tenants/office_a/_file_metadata').get());
    await assertFails(ctx.firestore().collection('tenants/office_a/_file_metadata').doc('f-new').set({ x: 1 }));
    await assertFails(ctx.firestore().collection('tenants/office_a/_file_metadata').doc('f-1').update({ x: 2 }));
    await assertFails(ctx.firestore().collection('tenants/office_a/_file_metadata').doc('f-1').delete());

    await assertFails(ctx.firestore().collection('_security_rate_limits').doc('rl-1').get());
    await assertFails(ctx.firestore().collection('tenants/office_a/_security_sessions').doc('sess-1').get());
    await assertFails(ctx.firestore().collection('unknown_collection').doc('x').get());
    await assertFails(ctx.firestore().collection('unknown_collection').doc('x').set({ y: 1 }));
  }

  // =========================================================================
  // 16. Production Environment Blocks Test Accounts + Storage Rules Deny All
  // =========================================================================
  await assertSucceeds(
    adminCtx.firestore().collection('tenants/office_a/office_settings').doc('main').update({
      appEnv: 'production',
      updatedAt: now,
    })
  );
  await assertFails(
    testAcctCtx.firestore().collection('tenants/office_a/clients').doc('client-test-blocked').set(makeClientPayload('tst-1', 'Ù…Ø­Ø§ÙˆÙ„Ø© Ø§Ø®ØªØ¨Ø§Ø± ÙÙŠ Ø§Ù„Ø¥Ù†ØªØ§Ø¬'))
  );

  const storageFile = adminCtx.storage().ref('office_files/document/test.pdf');
  await assertFails(storageFile.put(new Uint8Array([1, 2, 3])).then(() => true));
  await assertFails(storageFile.getDownloadURL());

  // =========================================================================
  // 17. MULTI-TENANT ISOLATION + PLATFORM LOCKOUT + LIVE KILL-SWITCH
  // =========================================================================
  const officeBAdminCtx = testEnv.authenticatedContext('adm-b', {
    email: 'admb@office-b.local',
    email_verified: true,
    tenantId: 'office_b',
    role: 'admin',
    isActive: true,
  });

  // 17A. Root legacy collections are strictly denied
  await assertFails(adminCtx.firestore().collection('clients').doc('client-1').get());
  await assertFails(adminCtx.firestore().collection('users').doc('adm-1').get());
  await assertFails(adminCtx.firestore().collection('office_settings').doc('main').get());

  // 17B. Platform control-plane collections are strictly denied to ALL clients
  for (const ctx of [unauthCtx, adminCtx, staffCtx, archivistCtx, officeBAdminCtx]) {
    await assertFails(ctx.firestore().collection('platform_tenants').doc('office_a').get());
    await assertFails(ctx.firestore().collection('platform_tenants').doc('office_a').update({ status: 'active' }));
    await assertFails(ctx.firestore().collection('platform_user_directory').doc('adm-1').get());
    await assertFails(ctx.firestore().collection('platform_audit_logs').doc('pa-1').get());
  }

  // 17C. Cross-tenant isolation: office_b Admin CANNOT read/list/write ANY collection inside office_a
  await assertFails(officeBAdminCtx.firestore().collection('tenants/office_a/clients').doc('client-1').get());
  await assertFails(officeBAdminCtx.firestore().collection('tenants/office_a/clients').get());
  await assertFails(officeBAdminCtx.firestore().collection('tenants/office_a/clients').doc('intruder').set(makeClientPayload('adm-b')));
  await assertFails(officeBAdminCtx.firestore().collection('tenants/office_a/companies').doc('comp-1').get());
  await assertFails(officeBAdminCtx.firestore().collection('tenants/office_a/users').doc('adm-1').get());
  await assertFails(officeBAdminCtx.firestore().collection('tenants/office_a/documents').doc('doc-1').get());
  await assertFails(officeBAdminCtx.firestore().collection('tenants/office_a/office_settings').doc('main').get());
  await assertFails(officeBAdminCtx.firestore().collection('tenants/office_a/chat_conversations').doc('conv-staff').get());
  await assertFails(officeBAdminCtx.firestore().collection('tenants/office_a/chat_messages').doc('msg-staff').get());
  await assertFails(officeBAdminCtx.firestore().collection('tenants/office_a/activity_logs').doc('log-1').get());

  // office_b Admin CAN create & read inside its own tenants/office_b namespace
  await assertSucceeds(officeBAdminCtx.firestore().collection('tenants/office_b/clients').doc('cli-b-1').set(makeClientPayload('adm-b', 'Ø¹Ù…ÙŠÙ„ Ù…ÙƒØªØ¨ Ø¨')));
  await assertSucceeds(officeBAdminCtx.firestore().collection('tenants/office_b/clients').doc('cli-b-1').get());

  // 17D. Live Kill-Switch: suspending office_a in platform_tenants IMMEDIATELY blocks office_a reads & writes while office_b keeps working
  await testEnv.withSecurityRulesDisabled(async (ctx) => {
    await ctx.firestore().collection('platform_tenants').doc('office_a').update({ status: 'suspended' });
  });
  await assertFails(adminCtx.firestore().collection('tenants/office_a/clients').doc('client-1').get());
  await assertFails(adminCtx.firestore().collection('tenants/office_a/clients').doc('cli-after-suspend').set(makeClientPayload('adm-1')));
  await assertFails(staffCtx.firestore().collection('tenants/office_a/clients').doc('client-1').get());
  await assertFails(archivistCtx.firestore().collection('tenants/office_a/clients').doc('client-1').get());
  // office_b remains 100% operational!
  await assertSucceeds(officeBAdminCtx.firestore().collection('tenants/office_b/clients').doc('cli-b-1').get());

  // =========================================================================
  // 18. PER-USER CUSTOM CLAIMS (canCreate / canEdit / canUpload)
  // =========================================================================
  const restrictedStaffCtx = testEnv.authenticatedContext('stf-restricted', {
    email: 'stf-restricted@office.local',
    email_verified: true,
    tenantId: 'office_b',
    role: 'staff',
    isActive: true,
    canCreate: false,
    canEdit: false,
    canUpload: false,
  });
  const empoweredArchivistCtx = testEnv.authenticatedContext('arc-empowered', {
    email: 'arc-empowered@office.local',
    email_verified: true,
    tenantId: 'office_b',
    role: 'archivist',
    isActive: true,
    canCreate: true,
    canEdit: false,
    canUpload: true,
  });
  await assertFails(
    restrictedStaffCtx.firestore().collection('tenants/office_b/clients').doc('cli-b-denied').set(makeClientPayload('stf-restricted'))
  );
  await assertFails(
    restrictedStaffCtx.firestore().collection('tenants/office_b/clients').doc('cli-b-1').update({ notes: 'Ù…Ø­Ø§ÙˆÙ„Ø© ØªØ¹Ø¯ÙŠÙ„', updatedAt: now })
  );
  await assertFails(
    restrictedStaffCtx.firestore().collection('tenants/office_b/documents').doc('doc-b-denied').set(makeDocPayload('stf-restricted'))
  );
  await assertSucceeds(
    empoweredArchivistCtx.firestore().collection('tenants/office_b/clients').doc('cli-b-arc').set(makeClientPayload('arc-empowered', 'Ø¹Ù…ÙŠÙ„ Ù…Ù† Ø§Ù„Ø£Ø±Ø´ÙŠÙ'))
  );
  await assertSucceeds(
    empoweredArchivistCtx.firestore().collection('tenants/office_b/documents').doc('doc-b-arc').set(makeDocPayload('arc-empowered'))
  );
  await assertFails(
    empoweredArchivistCtx.firestore().collection('tenants/office_b/clients').doc('cli-b-arc').update({ notes: 'Ù…Ù…Ù†ÙˆØ¹ Ø¨Ø¯ÙˆÙ† canEdit', updatedAt: now })
  );

  // =========================================================================
  // 19. MODULE 1: SALES INVOICES, CREDIT/DEBIT NOTES, SEND LOGS & COUNTERS
  // =========================================================================
  const officeCAdminCtx = testEnv.authenticatedContext('adm-c', {
    email: 'admc@office-c.local',
    email_verified: true,
    tenantId: 'office_c',
    role: 'admin',
    isActive: true,
  });

  await testEnv.withSecurityRulesDisabled(async (ctx) => {
    const db = ctx.firestore();
    await db.collection('platform_tenants').doc('office_c').set({
      tenantId: 'office_c',
      officeName: 'Ù…ÙƒØªØ¨ Ø¬',
      status: 'active',
      createdAt: now,
    });
    await db.collection('tenants/office_b/companies').doc('comp-b-1').set({
      companyName: 'Ø´Ø±ÙƒØ© Ø¨Ø§Ø¡ Ù„Ù„ØªÙˆØ±ÙŠØ¯Ø§Øª',
      normalizedName: 'Ø´Ø±ÙƒØ© Ø¨Ø§Ø¡ Ù„Ù„ØªÙˆØ±ÙŠØ¯Ø§Øª',
      status: 'active',
      isDeleted: false,
      createdAt: now,
      updatedAt: now,
      createdBy: 'adm-b',
    });
    await db.collection('tenants/office_b/invoices').doc('inv-b-issued').set({
      companyId: 'comp-b-1',
      companyName: 'Ø´Ø±ÙƒØ© Ø¨Ø§Ø¡ Ù„Ù„ØªÙˆØ±ÙŠØ¯Ø§Øª',
      invoiceNumber: 'INV-0001',
      buyerName: 'Ø´Ø±ÙƒØ© Ø§Ù„Ù…Ø´ØªØ±ÙŠ',
      issueDate: '2026-11-01',
      dueDate: '2026-11-15',
      vatPeriod: '2026-11',
      currency: 'EGP',
      items: [{ id: '1', description: 'Ø¨Ù†Ø¯', quantity: 1, unitPrice: 100, discount: 0, taxCategory: 'standard', taxRate: 14, lineSubtotal: 100, lineTax: 14, lineTotal: 114 }],
      subtotal: 100,
      taxTotal: 14,
      grandTotal: 114,
      paidAmount: 0,
      remainingAmount: 114,
      status: 'issued',
      isDeleted: false,
      createdAt: now,
      updatedAt: now,
      createdBy: 'adm-b',
    });
    await db.collection('tenants/office_b/credit_debit_notes').doc('note-b-1').set({
      noteType: 'credit',
      noteNumber: 'CN-0001',
      companyId: 'comp-b-1',
      originalInvoiceId: 'inv-b-issued',
      grandTotal: 57,
      createdAt: now,
    });
    await db.collection('tenants/office_b/invoice_send_logs').doc('send-b-1').set({
      invoiceId: 'inv-b-issued',
      channel: 'email',
      recipient: 'buyer@example.com',
      status: 'sent',
      sentAt: now,
    });
  });

  const makeDraftInvoicePayload = (createdBy: string, overrides: Record<string, unknown> = {}) => ({
    companyId: 'comp-b-1',
    companyName: 'Ø´Ø±ÙƒØ© Ø¨Ø§Ø¡ Ù„Ù„ØªÙˆØ±ÙŠØ¯Ø§Øª',
    invoiceNumber: '',
    buyerName: 'Ø¹Ù…ÙŠÙ„ Ù…Ø´ØªØ±ÙŠ Ø§Ø®ØªØ¨Ø§Ø±ÙŠ',
    issueDate: '2026-11-10',
    dueDate: '2026-11-24',
    vatPeriod: '2026-11',
    currency: 'EGP',
    items: [{ id: '1', description: 'Ø§Ø³ØªØ´Ø§Ø±Ø©', quantity: 1, unitPrice: 500, discount: 0, taxCategory: 'standard', taxRate: 14, lineSubtotal: 500, lineTax: 70, lineTotal: 570 }],
    subtotal: 500,
    taxTotal: 70,
    grandTotal: 570,
    paidAmount: 0,
    remainingAmount: 570,
    status: 'draft',
    isDeleted: false,
    createdAt: now,
    updatedAt: now,
    createdBy,
    ...overrides,
  });

  // 19A. Authorized create/update/delete of draft invoices; restricted denied
  await assertSucceeds(
    empoweredArchivistCtx.firestore().collection('tenants/office_b/invoices').doc('inv-b-draft-arc').set(makeDraftInvoicePayload('arc-empowered'))
  );
  await assertFails(
    restrictedStaffCtx.firestore().collection('tenants/office_b/invoices').doc('inv-b-draft-denied').set(makeDraftInvoicePayload('stf-restricted'))
  );
  await assertSucceeds(
    officeBAdminCtx.firestore().collection('tenants/office_b/invoices').doc('inv-b-draft-adm').set(makeDraftInvoicePayload('adm-b'))
  );
  await assertSucceeds(
    officeBAdminCtx.firestore().collection('tenants/office_b/invoices').doc('inv-b-draft-adm').update({ buyerName: 'Ù…Ø´ØªØ±ÙŠ Ù…Ø­Ø¯Ø«', updatedAt: now })
  );
  await assertSucceeds(
    officeBAdminCtx.firestore().collection('tenants/office_b/invoices').doc('inv-b-draft-adm').delete()
  );

  // 19B. Direct client cannot create invoice with non-empty number or status='issued', nor update/delete issued invoice
  await assertFails(
    officeBAdminCtx.firestore().collection('tenants/office_b/invoices').doc('inv-b-spoof-num').set(
      makeDraftInvoicePayload('adm-b', { invoiceNumber: 'INV-9999' })
    )
  );
  await assertFails(
    officeBAdminCtx.firestore().collection('tenants/office_b/invoices').doc('inv-b-spoof-status').set(
      makeDraftInvoicePayload('adm-b', { status: 'issued' })
    )
  );
  await assertFails(
    officeBAdminCtx.firestore().collection('tenants/office_b/invoices').doc('inv-b-issued').update({ buyerName: 'ØªÙ„Ø§Ø¹Ø¨', updatedAt: now })
  );
  await assertFails(
    officeBAdminCtx.firestore().collection('tenants/office_b/invoices').doc('inv-b-issued').delete()
  );

  // 19C. _invoice_counters locked completely; credit_debit_notes & invoice_send_logs allow member read, deny client write
  await assertFails(officeBAdminCtx.firestore().collection('tenants/office_b/_invoice_counters').doc('comp-b-1').get());
  await assertFails(officeBAdminCtx.firestore().collection('tenants/office_b/_invoice_counters').doc('comp-b-1').set({ lastInvoiceSeq: 99 }));
  await assertSucceeds(officeBAdminCtx.firestore().collection('tenants/office_b/credit_debit_notes').doc('note-b-1').get());
  await assertFails(officeBAdminCtx.firestore().collection('tenants/office_b/credit_debit_notes').doc('note-b-2').set({ noteNumber: 'CN-0002' }));
  await assertSucceeds(officeBAdminCtx.firestore().collection('tenants/office_b/invoice_send_logs').doc('send-b-1').get());
  await assertFails(officeBAdminCtx.firestore().collection('tenants/office_b/invoice_send_logs').doc('send-b-2').set({ status: 'sent' }));

  // 19D. Cross-tenant office_c user CANNOT read/list/write office_b invoices, notes, or send logs
  await assertFails(officeCAdminCtx.firestore().collection('tenants/office_b/invoices').doc('inv-b-issued').get());
  await assertFails(officeCAdminCtx.firestore().collection('tenants/office_b/invoices').get());
  await assertFails(officeCAdminCtx.firestore().collection('tenants/office_b/invoices').doc('inv-cross').set(makeDraftInvoicePayload('adm-c')));
  await assertFails(officeCAdminCtx.firestore().collection('tenants/office_b/credit_debit_notes').doc('note-b-1').get());
  await assertFails(officeCAdminCtx.firestore().collection('tenants/office_b/invoice_send_logs').doc('send-b-1').get());

  // =========================================================================
  // 20. PURCHASES & OPERATING EXPENSES (SERVER-ONLY WRITES + TENANT READ)
  // =========================================================================
  await testEnv.withSecurityRulesDisabled(async (ctx) => {
    const db = ctx.firestore();
    await db.collection('tenants/office_b/purchases').doc('pur-b-1').set({
      companyId: 'comp-b-1',
      companyName: 'Ø´Ø±ÙƒØ© Ø¨Ø§Ø¡ Ù„Ù„ØªÙˆØ±ÙŠØ¯Ø§Øª',
      supplierName: 'Ù…ÙˆØ±Ø¯ Ù…Ø¹ØªÙ…Ø¯',
      supplierInvoiceNumber: 'SUP-B-1',
      purchaseDate: '2026-11-10',
      vatPeriod: '2026-11',
      subtotal: 1000,
      deductibleVatTotal: 140,
      grandTotal: 1140,
      status: 'recorded',
      documentFileId: 'file-b-1',
      isDeleted: false,
      createdAt: now,
      updatedAt: now,
      createdBy: 'adm-b',
    });
    await db.collection('tenants/office_b/company_expenses').doc('exp-b-1').set({
      companyId: 'comp-b-1',
      companyName: 'Ø´Ø±ÙƒØ© Ø¨Ø§Ø¡ Ù„Ù„ØªÙˆØ±ÙŠØ¯Ø§Øª',
      expenseDate: '2026-11-11',
      vatPeriod: '2026-11',
      category: 'rent',
      title: 'Ø¥ÙŠØ¬Ø§Ø± Ù…ÙƒØªØ¨',
      amount: 5000,
      vatAmount: 0,
      totalAmount: 5000,
      status: 'recorded',
      isDeleted: false,
      createdAt: now,
      updatedAt: now,
      createdBy: 'adm-b',
    });
  });

  // 20A. Tenant members can read/list purchases & expenses, CANNOT write directly from client
  await assertSucceeds(empoweredArchivistCtx.firestore().collection('tenants/office_b/purchases').doc('pur-b-1').get());
  await assertSucceeds(officeBAdminCtx.firestore().collection('tenants/office_b/purchases').get());
  await assertSucceeds(empoweredArchivistCtx.firestore().collection('tenants/office_b/company_expenses').doc('exp-b-1').get());
  await assertSucceeds(officeBAdminCtx.firestore().collection('tenants/office_b/company_expenses').get());

  await assertFails(
    officeBAdminCtx.firestore().collection('tenants/office_b/purchases').doc('pur-client-write').set({
      companyId: 'comp-b-1',
      supplierInvoiceNumber: 'SPOOF-1',
      status: 'recorded',
    }),
  );
  await assertFails(
    officeBAdminCtx.firestore().collection('tenants/office_b/purchases').doc('pur-b-1').update({ status: 'paid' }),
  );
  await assertFails(
    officeBAdminCtx.firestore().collection('tenants/office_b/purchases').doc('pur-b-1').delete(),
  );
  await assertFails(
    officeBAdminCtx.firestore().collection('tenants/office_b/company_expenses').doc('exp-client-write').set({
      companyId: 'comp-b-1',
      amount: 100,
    }),
  );
  await assertFails(
    officeBAdminCtx.firestore().collection('tenants/office_b/company_expenses').doc('exp-b-1').update({ amount: 9999 }),
  );
  await assertFails(
    officeBAdminCtx.firestore().collection('tenants/office_b/company_expenses').doc('exp-b-1').delete(),
  );

  // 20B. Cross-tenant isolation on purchases & company_expenses
  await assertFails(officeCAdminCtx.firestore().collection('tenants/office_b/purchases').doc('pur-b-1').get());
  await assertFails(officeCAdminCtx.firestore().collection('tenants/office_b/purchases').get());
  await assertFails(officeCAdminCtx.firestore().collection('tenants/office_b/company_expenses').doc('exp-b-1').get());
  await assertFails(officeCAdminCtx.firestore().collection('tenants/office_b/company_expenses').get());

  // =========================================================================
  // 21. VAT PERIODS (SERVER-ONLY WRITES + TENANT MEMBER READ)
  // =========================================================================
  await testEnv.withSecurityRulesDisabled(async (ctx) => {
    const db = ctx.firestore();
    await db.collection('tenants/office_b/vat_periods').doc('comp-b-1__2026-11').set({
      companyId: 'comp-b-1',
      companyName: 'Ø´Ø±ÙƒØ© Ø¨Ø§Ø¡ Ù„Ù„ØªÙˆØ±ÙŠØ¯Ø§Øª',
      vatPeriod: '2026-11',
      status: 'closed',
      filingDueDate: '2026-12-28',
      openingCreditCarryforward: 0,
      closingCreditCarryforward: 120,
      updatedAt: now,
      updatedBy: 'adm-b',
    });
  });

  await assertSucceeds(empoweredArchivistCtx.firestore().collection('tenants/office_b/vat_periods').doc('comp-b-1__2026-11').get());
  await assertSucceeds(officeBAdminCtx.firestore().collection('tenants/office_b/vat_periods').get());

  await assertFails(
    officeBAdminCtx.firestore().collection('tenants/office_b/vat_periods').doc('comp-b-1__2026-12').set({
      companyId: 'comp-b-1',
      vatPeriod: '2026-12',
      status: 'closed',
    }),
  );
  await assertFails(
    officeBAdminCtx.firestore().collection('tenants/office_b/vat_periods').doc('comp-b-1__2026-11').update({
      status: 'open',
    }),
  );
  await assertFails(
    officeBAdminCtx.firestore().collection('tenants/office_b/vat_periods').doc('comp-b-1__2026-11').delete(),
  );

  await assertFails(officeCAdminCtx.firestore().collection('tenants/office_b/vat_periods').doc('comp-b-1__2026-11').get());
  await assertFails(officeCAdminCtx.firestore().collection('tenants/office_b/vat_periods').get());

  // =========================================================================
  // 22. ETA E-INVOICING CREDENTIALS (LOCKED 100%) & ETA DOCUMENTS
  // =========================================================================
  await testEnv.withSecurityRulesDisabled(async (ctx) => {
    const db = ctx.firestore();
    await db.collection('tenants/office_b/_eta_credentials').doc('comp-b-1').set({
      companyId: 'comp-b-1',
      environment: 'preprod',
      clientId: 'id-123',
      clientSecretEncrypted: 'v1:aes256gcm:sealed',
    });
    await db.collection('tenants/office_b/eta_documents').doc('eta-b-1').set({
      companyId: 'comp-b-1',
      companyName: 'Ø´Ø±ÙƒØ© Ø¨Ø§Ø¡ Ù„Ù„ØªÙˆØ±ÙŠØ¯Ø§Øª',
      sourceType: 'invoice',
      sourceId: 'inv-b-issued',
      sourceNumber: 'INV-0001',
      status: 'valid',
      etaUuid: 'UUID-B-1',
      createdAt: now,
      updatedAt: now,
      createdBy: 'adm-b',
    });
  });

  // 22A. _eta_credentials MUST be completely unreadable & unwritable even by tenant admin
  await assertFails(officeBAdminCtx.firestore().collection('tenants/office_b/_eta_credentials').doc('comp-b-1').get());
  await assertFails(officeBAdminCtx.firestore().collection('tenants/office_b/_eta_credentials').get());
  await assertFails(
    officeBAdminCtx.firestore().collection('tenants/office_b/_eta_credentials').doc('comp-b-1').set({
      clientId: 'spoof',
    }),
  );

  // 22B. eta_documents allows member read, denies client write, isolates cross-tenant
  await assertSucceeds(empoweredArchivistCtx.firestore().collection('tenants/office_b/eta_documents').doc('eta-b-1').get());
  await assertSucceeds(officeBAdminCtx.firestore().collection('tenants/office_b/eta_documents').get());
  await assertFails(
    officeBAdminCtx.firestore().collection('tenants/office_b/eta_documents').doc('eta-client-spoof').set({
      companyId: 'comp-b-1',
      status: 'valid',
    }),
  );
  await assertFails(
    officeBAdminCtx.firestore().collection('tenants/office_b/eta_documents').doc('eta-b-1').update({ status: 'cancelled' }),
  );
  await assertFails(officeCAdminCtx.firestore().collection('tenants/office_b/eta_documents').doc('eta-b-1').get());
  await assertFails(officeCAdminCtx.firestore().collection('tenants/office_b/eta_documents').get());

  // 22C. eta_item_codes allows member read, denies client write, isolates cross-tenant
  await testEnv.withSecurityRulesDisabled(async (ctx) => {
    const db = ctx.firestore();
    await db.collection('tenants/office_b/eta_item_codes').doc('comp-b-1__EG_1001').set({
      companyId: 'comp-b-1',
      codeType: 'EGS',
      itemCode: 'EG-300456789-1001',
      codeNameAr: 'ØªÙˆØ±ÙŠØ¯ Ù…Ø¹Ø¯Ø§Øª',
      active: true,
      source: 'eta_portal_sync',
      updatedAt: now,
      updatedBy: 'adm-b',
    });
  });

  await assertSucceeds(empoweredArchivistCtx.firestore().collection('tenants/office_b/eta_item_codes').doc('comp-b-1__EG_1001').get());
  await assertSucceeds(officeBAdminCtx.firestore().collection('tenants/office_b/eta_item_codes').get());
  await assertFails(
    officeBAdminCtx.firestore().collection('tenants/office_b/eta_item_codes').doc('comp-b-1__spoof').set({
      companyId: 'comp-b-1',
      itemCode: 'EG-SPOOF',
    }),
  );
  await assertFails(
    officeBAdminCtx.firestore().collection('tenants/office_b/eta_item_codes').doc('comp-b-1__EG_1001').update({
      codeNameAr: 'ØªÙ„Ø§Ø¹Ø¨',
    }),
  );
  await assertFails(
    officeBAdminCtx.firestore().collection('tenants/office_b/eta_item_codes').doc('comp-b-1__EG_1001').delete(),
  );
  await assertFails(officeCAdminCtx.firestore().collection('tenants/office_b/eta_item_codes').doc('comp-b-1__EG_1001').get());
  await assertFails(officeCAdminCtx.firestore().collection('tenants/office_b/eta_item_codes').get());

  // =========================================================================
  // 23. MODULE 6: GOVERNMENT SUBMISSIONS (SERVER-ONLY WRITE, TENANT MEMBER READ)
  // =========================================================================
  await testEnv.withSecurityRulesDisabled(async (ctx) => {
    const db = ctx.firestore();
    await db.collection('tenants/office_b/gov_submissions').doc('gov-b-1').set({
      companyId: 'comp-b-1',
      companyName: 'Ø´Ø±ÙƒØ© Ø¨Ø§Ø¡ Ù„Ù„ØªÙˆØ±ÙŠØ¯Ø§Øª',
      authorityType: 'eta_vat',
      title: 'Ø¥Ù‚Ø±Ø§Ø± Ø§Ù„Ù‚ÙŠÙ…Ø© Ø§Ù„Ù…Ø¶Ø§ÙØ© (2026-11)',
      taxPeriod: '2026-11',
      dueDate: '2026-12-28',
      status: 'pending',
      portalChannel: 'eta_portal_manual',
      isDeleted: false,
      createdAt: now,
      updatedAt: now,
      createdBy: 'adm-b',
    });
  });

  await assertSucceeds(empoweredArchivistCtx.firestore().collection('tenants/office_b/gov_submissions').doc('gov-b-1').get());
  await assertSucceeds(officeBAdminCtx.firestore().collection('tenants/office_b/gov_submissions').get());
  await assertFails(
    officeBAdminCtx.firestore().collection('tenants/office_b/gov_submissions').doc('gov-spoof').set({
      companyId: 'comp-b-1',
      status: 'submitted',
    }),
  );
  await assertFails(
    officeBAdminCtx.firestore().collection('tenants/office_b/gov_submissions').doc('gov-b-1').update({
      status: 'paid',
    }),
  );
  await assertFails(officeBAdminCtx.firestore().collection('tenants/office_b/gov_submissions').doc('gov-b-1').delete());
  await assertFails(officeCAdminCtx.firestore().collection('tenants/office_b/gov_submissions').doc('gov-b-1').get());
  await assertFails(officeCAdminCtx.firestore().collection('tenants/office_b/gov_submissions').get());

  // =========================================================================
  // 24. MODULE 7: OFFICE FEES CONTRACTS & BILLS (SERVER-ONLY WRITE, TENANT READ)
  // =========================================================================
  await testEnv.withSecurityRulesDisabled(async (ctx) => {
    const db = ctx.firestore();
    await db.collection('tenants/office_b/office_fee_contracts').doc('feec-b-1').set({
      companyId: 'comp-b-1',
      companyName: 'Ø´Ø±ÙƒØ© Ø¨Ø§Ø¡ Ù„Ù„ØªÙˆØ±ÙŠØ¯Ø§Øª',
      title: 'Ø£ØªØ¹Ø§Ø¨ Ù…Ø­Ø§Ø³Ø¨Ø© Ø´Ù‡Ø±ÙŠØ©',
      billingCycle: 'monthly',
      amount: 3000,
      dueDayOfMonth: 10,
      startDate: '2026-01-01',
      status: 'active',
      isDeleted: false,
      createdAt: now,
      updatedAt: now,
      createdBy: 'adm-b',
    });
    await db.collection('tenants/office_b/office_fee_bills').doc('feeb-b-1').set({
      companyId: 'comp-b-1',
      companyName: 'Ø´Ø±ÙƒØ© Ø¨Ø§Ø¡ Ù„Ù„ØªÙˆØ±ÙŠØ¯Ø§Øª',
      billNumber: 'FEE-202611-B1',
      title: 'Ø£ØªØ¹Ø§Ø¨ Ù†ÙˆÙÙ…Ø¨Ø± 2026',
      billingPeriod: '2026-11',
      issueDate: '2026-11-01',
      dueDate: '2026-11-10',
      amount: 3000,
      paidAmount: 0,
      remainingAmount: 3000,
      status: 'unpaid',
      payments: [],
      isDeleted: false,
      createdAt: now,
      updatedAt: now,
      createdBy: 'adm-b',
    });
  });

  await assertSucceeds(empoweredArchivistCtx.firestore().collection('tenants/office_b/office_fee_contracts').doc('feec-b-1').get());
  await assertSucceeds(officeBAdminCtx.firestore().collection('tenants/office_b/office_fee_contracts').get());
  await assertSucceeds(empoweredArchivistCtx.firestore().collection('tenants/office_b/office_fee_bills').doc('feeb-b-1').get());
  await assertSucceeds(officeBAdminCtx.firestore().collection('tenants/office_b/office_fee_bills').get());

  await assertFails(
    officeBAdminCtx.firestore().collection('tenants/office_b/office_fee_contracts').doc('feec-spoof').set({
      companyId: 'comp-b-1',
      amount: 1000,
    }),
  );
  await assertFails(
    officeBAdminCtx.firestore().collection('tenants/office_b/office_fee_bills').doc('feeb-b-1').update({
      status: 'paid',
    }),
  );
  await assertFails(officeBAdminCtx.firestore().collection('tenants/office_b/office_fee_bills').doc('feeb-b-1').delete());
  await assertFails(officeCAdminCtx.firestore().collection('tenants/office_b/office_fee_contracts').doc('feec-b-1').get());
  await assertFails(officeCAdminCtx.firestore().collection('tenants/office_b/office_fee_contracts').get());
  await assertFails(officeCAdminCtx.firestore().collection('tenants/office_b/office_fee_bills').doc('feeb-b-1').get());
  await assertFails(officeCAdminCtx.firestore().collection('tenants/office_b/office_fee_bills').get());

  // =========================================================================
  // 25. MODULE 8: ORIGINAL DOCUMENT CUSTODY (SERVER-ONLY WRITE, TENANT READ)
  // =========================================================================
  await testEnv.withSecurityRulesDisabled(async (ctx) => {
    const db = ctx.firestore();
    await db.collection('tenants/office_b/doc_custody_items').doc('cus-b-1').set({
      custodyCode: 'CUS-202611-B1',
      companyId: 'comp-b-1',
      companyName: 'Ø´Ø±ÙƒØ© Ø¨Ø§Ø¡ Ù„Ù„ØªÙˆØ±ÙŠØ¯Ø§Øª',
      category: 'eseal_token',
      title: 'ØªÙˆÙƒÙ† Ø§Ù„Ø®ØªÙ… Ø§Ù„Ø¥Ù„ÙƒØªØ±ÙˆÙ†ÙŠ',
      quantityTotal: 1,
      quantityInOffice: 1,
      deliveredByName: 'ÙˆÙƒÙŠÙ„ Ø§Ù„Ø´Ø±ÙƒØ©',
      receivedByUid: 'adm-b',
      receivedByName: 'Ù…Ø¯ÙŠØ± Ø¨Ø§Ø¡',
      receivedDate: '2026-11-28',
      status: 'in_office',
      history: [],
      isDeleted: false,
      createdAt: now,
      updatedAt: now,
      createdBy: 'adm-b',
    });
  });

  await assertSucceeds(empoweredArchivistCtx.firestore().collection('tenants/office_b/doc_custody_items').doc('cus-b-1').get());
  await assertSucceeds(officeBAdminCtx.firestore().collection('tenants/office_b/doc_custody_items').get());
  await assertFails(
    officeBAdminCtx.firestore().collection('tenants/office_b/doc_custody_items').doc('cus-spoof').set({
      companyId: 'comp-b-1',
      status: 'returned',
    }),
  );
  await assertFails(
    officeBAdminCtx.firestore().collection('tenants/office_b/doc_custody_items').doc('cus-b-1').update({
      quantityInOffice: 0,
    }),
  );
  await assertFails(officeBAdminCtx.firestore().collection('tenants/office_b/doc_custody_items').doc('cus-b-1').delete());
  await assertFails(officeCAdminCtx.firestore().collection('tenants/office_b/doc_custody_items').doc('cus-b-1').get());
  await assertFails(officeCAdminCtx.firestore().collection('tenants/office_b/doc_custody_items').get());

  // =========================================================================
  // 26. MODULE 9: ESTIMATED P&L CONFIGS (SERVER-ONLY WRITE, TENANT READ)
  // =========================================================================
  await testEnv.withSecurityRulesDisabled(async (ctx) => {
    const db = ctx.firestore();
    await db.collection('tenants/office_b/company_pnl_configs').doc('comp-b-1__2026').set({
      companyId: 'comp-b-1',
      companyName: 'Ø´Ø±ÙƒØ© Ø¨Ø§Ø¡ Ù„Ù„ØªÙˆØ±ÙŠØ¯Ø§Øª',
      periodKey: '2026',
      taxRegime: 'corporate_22_5',
      openingInventory: 10000,
      closingInventory: 5000,
      estimatedDepreciation: 1200,
      otherIncome: 0,
      otherDeductions: 0,
      updatedAt: now,
      updatedBy: 'adm-b',
    });
  });

  await assertSucceeds(empoweredArchivistCtx.firestore().collection('tenants/office_b/company_pnl_configs').doc('comp-b-1__2026').get());
  await assertSucceeds(officeBAdminCtx.firestore().collection('tenants/office_b/company_pnl_configs').get());
  await assertFails(
    officeBAdminCtx.firestore().collection('tenants/office_b/company_pnl_configs').doc('comp-b-1__spoof').set({
      companyId: 'comp-b-1',
      periodKey: '2026',
    }),
  );
  await assertFails(
    officeBAdminCtx.firestore().collection('tenants/office_b/company_pnl_configs').doc('comp-b-1__2026').update({
      openingInventory: 999999,
    }),
  );
  await assertFails(officeBAdminCtx.firestore().collection('tenants/office_b/company_pnl_configs').doc('comp-b-1__2026').delete());
  await assertFails(officeCAdminCtx.firestore().collection('tenants/office_b/company_pnl_configs').doc('comp-b-1__2026').get());
  await assertFails(officeCAdminCtx.firestore().collection('tenants/office_b/company_pnl_configs').get());
});

