const {
  initializeTestEnvironment,
  assertFails,
  assertSucceeds,
} = require("@firebase/rules-unit-testing");
const { test, before, after, beforeEach } = require("node:test");
const fs = require("node:fs");
const path = require("node:path");
const rulesTestingDir = path.dirname(require.resolve("@firebase/rules-unit-testing"));
const firebase = require(require.resolve("firebase/compat/app", { paths: [rulesTestingDir] }));
require(require.resolve("firebase/compat/firestore", { paths: [rulesTestingDir] }));
const serverTimestamp = () => firebase.firestore.FieldValue.serverTimestamp();

let testEnv;
const PROJECT_ID = process.env.GCP_PROJECT || "demo-no-project";
const SUPER_ADMIN_UID = "super_admin_uid";
const SUPER_ADMIN_EMAIL = "saamikinghacker@gmail.com";
const REQUESTER_UID = "requester_uid_01";
const REQUESTER_EMAIL = "candidate@gmail.com";
const ATTACKER_UID = "attacker_uid_02";
const ATTACKER_EMAIL = "intruder@gmail.com";

const [emulatorHost, emulatorPortStr] = (process.env.FIRESTORE_EMULATOR_HOST || "127.0.0.1:8085").split(":");
const emulatorPort = parseInt(emulatorPortStr, 10);

before(async () => {
  const rules = fs.readFileSync("./firestore.rules", "utf8");
  testEnv = await initializeTestEnvironment({
    projectId: PROJECT_ID,
    firestore: {
      rules,
      host: emulatorHost,
      port: emulatorPort,
    },
  });
});

after(async () => {
  if (testEnv) {
    await testEnv.cleanup();
  }
});

beforeEach(async () => {
  if (testEnv) {
    await testEnv.clearFirestore();
  }
});

test("Unauthenticated user: cannot read or write any collection", async () => {
  const unauthDb = testEnv.unauthenticatedContext().firestore();
  await assertFails(unauthDb.collection("users").doc(SUPER_ADMIN_UID).collection("admin_security").doc("vault").get());
  await assertFails(unauthDb.collection("admin_access_requests").get());
  await assertFails(unauthDb.collection("blocked_emails").get());
});

test("Super Admin (saamikinghacker@gmail.com): immediate full Vault, Logs, and Device CRUD", async () => {
  const superDb = testEnv.authenticatedContext(SUPER_ADMIN_UID, {
    email: SUPER_ADMIN_EMAIL,
    email_verified: true,
  }).firestore();
  const now = new Date(Date.now() - 5000);
  const vaultRef = superDb.collection("users").doc(SUPER_ADMIN_UID).collection("admin_security").doc("vault");

  await assertSucceeds(
    vaultRef.set({
      userId: SUPER_ADMIN_UID,
      adminEmail: SUPER_ADMIN_EMAIL,
      pinHash: "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6",
      pinSalt: "00112233445566778899aabbccddeeff",
      failedAttempts: 0,
      lockoutUntilMillis: 0,
      shieldActiveCount: 0,
      createdAt: now,
      updatedAt: now,
    })
  );

  await assertSucceeds(
    superDb.collection("users").doc(SUPER_ADMIN_UID).collection("monitored_devices").doc("dev_1").set({
      userId: SUPER_ADMIN_UID,
      deviceKey: "AA:BB:CC:DD:EE:FF",
      deviceName: "Galaxy S24 Ultra",
      transport: "BLE",
      rssi: -58,
      trustStatus: "FLAGGED",
      notes: "Perimeter alert",
      createdAt: now,
      updatedAt: now,
    })
  );
});

test("Non-Super-Admin cannot create Vault without Super Admin approval, and opens once approved", async () => {
  const reqCtx = testEnv.authenticatedContext(REQUESTER_UID, {
    email: REQUESTER_EMAIL,
    email_verified: true,
  });
  const reqDb = reqCtx.firestore();
  const now = new Date(Date.now() - 5000);

  // Blocked from creating vault before approval
  await assertFails(
    reqDb.collection("users").doc(REQUESTER_UID).collection("admin_security").doc("vault").set({
      userId: REQUESTER_UID,
      adminEmail: REQUESTER_EMAIL,
      pinHash: "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6",
      pinSalt: "00112233445566778899aabbccddeeff",
      failedAttempts: 0,
      lockoutUntilMillis: 0,
      shieldActiveCount: 0,
      createdAt: now,
      updatedAt: now,
    })
  );

  // Submit PENDING access request using serverTimestamp
  const reqDocRef = reqDb.collection("admin_access_requests").doc(REQUESTER_UID);
  await assertSucceeds(
    reqDocRef.set({
      userId: REQUESTER_UID,
      email: REQUESTER_EMAIL,
      displayName: "Candidate User",
      status: "PENDING",
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    })
  );

  // Requester cannot self-approve!
  await assertFails(
    reqDocRef.update({
      status: "APPROVED",
      reviewedBy: REQUESTER_EMAIL,
      updatedAt: serverTimestamp(),
    })
  );

  // Super Admin approves within 2h
  const superDb = testEnv.authenticatedContext(SUPER_ADMIN_UID, {
    email: SUPER_ADMIN_EMAIL,
    email_verified: true,
  }).firestore();
  await assertSucceeds(
    superDb.collection("admin_access_requests").doc(REQUESTER_UID).update({
      status: "APPROVED",
      reviewedBy: SUPER_ADMIN_EMAIL,
      updatedAt: serverTimestamp(),
    })
  );

  // Now requester CAN initialize their Vault
  await assertSucceeds(
    reqDb.collection("users").doc(REQUESTER_UID).collection("admin_security").doc("vault").set({
      userId: REQUESTER_UID,
      adminEmail: REQUESTER_EMAIL,
      pinHash: "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6",
      pinSalt: "00112233445566778899aabbccddeeff",
      failedAttempts: 0,
      lockoutUntilMillis: 0,
      shieldActiveCount: 0,
      createdAt: now,
      updatedAt: now,
    })
  );
});

test("2-Hour expiry permanently blocks unapproved email and prevents Super Admin late approval or retry", async () => {
  const threeHoursAgo = new Date(Date.now() - 3 * 60 * 60 * 1000);
  await testEnv.withSecurityRulesDisabled(async (ctx) => {
    await ctx.firestore().collection("admin_access_requests").doc(ATTACKER_UID).set({
      userId: ATTACKER_UID,
      email: ATTACKER_EMAIL,
      displayName: "Late Requester",
      status: "PENDING",
      createdAt: threeHoursAgo,
      updatedAt: threeHoursAgo,
    });
  });

  const superDb = testEnv.authenticatedContext(SUPER_ADMIN_UID, {
    email: SUPER_ADMIN_EMAIL,
    email_verified: true,
  }).firestore();

  // Super Admin cannot approve an expired (>2h) request
  await assertFails(
    superDb.collection("admin_access_requests").doc(ATTACKER_UID).update({
      status: "APPROVED",
      reviewedBy: SUPER_ADMIN_EMAIL,
      updatedAt: serverTimestamp(),
    })
  );

  // Transition expired request -> BLOCKED and permanently block email
  const attackerDb = testEnv.authenticatedContext(ATTACKER_UID, {
    email: ATTACKER_EMAIL,
    email_verified: true,
  }).firestore();

  await assertSucceeds(
    attackerDb.collection("admin_access_requests").doc(ATTACKER_UID).update({
      status: "BLOCKED",
      reviewedBy: "AUTO_EXPIRY_2H",
      updatedAt: serverTimestamp(),
    })
  );
  await assertSucceeds(
    attackerDb.collection("blocked_emails").doc(ATTACKER_EMAIL).set({
      email: ATTACKER_EMAIL,
      reason: "Super Admin approval window (2 hours) expired.",
      blockedBy: "AUTO_EXPIRY_2H",
      createdAt: serverTimestamp(),
    })
  );

  // Permanent block cannot be deleted or bypassed even with a new UID
  await assertFails(attackerDb.collection("blocked_emails").doc(ATTACKER_EMAIL).delete());
  await assertFails(superDb.collection("blocked_emails").doc(ATTACKER_EMAIL).delete());

  const retryDb = testEnv.authenticatedContext("attacker_new_uid", {
    email: ATTACKER_EMAIL,
    email_verified: true,
  }).firestore();
  await assertFails(
    retryDb.collection("admin_access_requests").doc("attacker_new_uid").set({
      userId: "attacker_new_uid",
      email: ATTACKER_EMAIL,
      displayName: "Retry",
      status: "PENDING",
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    })
  );
});
