package org.cryptomator.vfs.test;

import com.google.gson.JsonObject;
import com.nimbusds.jose.EncryptionMethod;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWEAlgorithm;
import com.nimbusds.jose.JWEHeader;
import com.nimbusds.jose.JWEObject;
import com.nimbusds.jose.Payload;
import com.nimbusds.jose.crypto.ECDHDecrypter;
import com.nimbusds.jose.crypto.ECDHEncrypter;
import com.nimbusds.jose.crypto.PasswordBasedEncrypter;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

class HubLoginHelperTest {

	// the protected header of a vault.uvf created by a local Hub instance
	private static final String HUB_PROTECTED_HEADER = "eyJjdHkiOiJqc29uIiwiY3JpdCI6WyJ1dmYuc3BlYy52ZXJzaW9uIl0sInV2Zi5zcGVjLnZlcnNpb24iOjEsIm9yZy5jcnlwdG9tYXRvci5odWIuY2Fub25pY2FsIjoiaHR0cDovL2xvY2FsaG9zdDozMDAwL2FwaS92YXVsdHMvNDZmODNjNmYtNDdhYy00ZjVlLThkNWUtMGUyYThiM2ExNmViL3V2Zi92YXVsdC51dmYiLCJlbmMiOiJBMjU2R0NNIn0";

	private static byte[] vaultUvf(String protectedHeader) {
		return ("{\"protected\":\"" + protectedHeader + "\",\"recipients\":[],\"iv\":\"\",\"ciphertext\":\"\",\"tag\":\"\"}").getBytes(StandardCharsets.UTF_8);
	}

	private static KeyPair p384() throws Exception {
		var generator = KeyPairGenerator.getInstance("EC");
		generator.initialize(new ECGenParameterSpec("secp384r1"));
		return generator.generateKeyPair();
	}

	private static JWEObject encryptFor(ECPublicKey recipient, String payload) throws JOSEException {
		var jwe = new JWEObject(new JWEHeader.Builder(JWEAlgorithm.ECDH_ES, EncryptionMethod.A256GCM).build(), new Payload(payload));
		jwe.encrypt(new ECDHEncrypter(recipient));
		return jwe;
	}

	@Test
	@DisplayName("a Hub-managed vault names its canonical URL in the protected header")
	void canonicalUrl() throws IOException {
		assertEquals("http://localhost:3000/api/vaults/46f83c6f-47ac-4f5e-8d5e-0e2a8b3a16eb/uvf/vault.uvf", HubLoginHelper.canonicalUrl(vaultUvf(HUB_PROTECTED_HEADER)));
	}

	@Test
	@DisplayName("a vault without the Hub header is not Hub-managed")
	void notHubManaged() throws IOException {
		var header = Base64.getUrlEncoder().withoutPadding().encodeToString("{\"enc\":\"A256GCM\"}".getBytes(StandardCharsets.UTF_8));

		assertNull(HubLoginHelper.canonicalUrl(vaultUvf(header)));
		assertNull(HubLoginHelper.forVault(vaultUvf(header)));
	}

	@Test
	@DisplayName("garbage is rejected as such")
	void garbage() {
		var garbage = "not json".getBytes(StandardCharsets.UTF_8);

		assertThrows(IOException.class, () -> HubLoginHelper.canonicalUrl(garbage));
	}

	@Test
	@DisplayName("the canonical URL yields API base and vault id")
	void location() throws IOException {
		var location = HubLoginHelper.HubVaultLocation.parse("http://localhost:3000/api/vaults/46f83c6f-47ac-4f5e-8d5e-0e2a8b3a16eb/uvf/vault.uvf");

		assertEquals(URI.create("http://localhost:3000/api/"), location.apiBase());
		assertEquals("46f83c6f-47ac-4f5e-8d5e-0e2a8b3a16eb", location.vaultId());
		assertEquals(URI.create("http://localhost:3000/api/config"), location.apiBase().resolve("config"));
	}

	@Test
	@DisplayName("a canonical URL of another shape is rejected")
	void malformedLocation() {
		assertThrows(IOException.class, () -> HubLoginHelper.HubVaultLocation.parse("http://localhost:3000/api/vaults/x/vault.cryptomator"));
	}

	@Test
	@DisplayName("the built-in device key pair matches")
	void deviceKeyPair() throws Exception {
		var devicePublicKey = HubLoginHelper.decodePublicKey(HubLoginHelper.DEVICE_PUBLIC_KEY_SPKI);
		var devicePrivateKey = HubLoginHelper.decodePrivateKey(HubLoginHelper.DEVICE_PRIVATE_KEY_PKCS8);
		var userKey = p384();
		var payload = "{\"key\":\"" + Base64.getEncoder().encodeToString(userKey.getPrivate().getEncoded()) + "\"}";

		var decrypted = HubLoginHelper.decryptUserKey(encryptFor(devicePublicKey, payload), devicePrivateKey);

		assertArrayEquals(userKey.getPrivate().getEncoded(), decrypted.getEncoded());
	}

	@Test
	@DisplayName("the member key is the raw AES key from the access token")
	void memberKey() throws Exception {
		var userKey = p384();
		var raw = new byte[32];
		new java.security.SecureRandom().nextBytes(raw);
		var payload = "{\"key\":\"" + Base64.getEncoder().encodeToString(raw) + "\",\"recoveryKey\":null}";

		var memberKey = HubLoginHelper.decryptMemberKey(encryptFor((ECPublicKey) userKey.getPublic(), payload), (ECPrivateKey) userKey.getPrivate());

		assertEquals("AES", memberKey.getAlgorithm());
		assertArrayEquals(raw, memberKey.getEncoded());
	}

	@Test
	@DisplayName("a JWE for somebody else cannot be decrypted")
	void wrongRecipient() throws Exception {
		var jwe = encryptFor((ECPublicKey) p384().getPublic(), "{\"key\":\"AAAA\"}");
		var other = (ECPrivateKey) p384().getPrivate();

		assertThrows(IOException.class, () -> HubLoginHelper.decryptMemberKey(jwe, other));
	}

	@Test
	@DisplayName("the user's keys are unlocked with the account key and re-encrypted for the device unchanged")
	void registration() throws Exception {
		var userKeys = new JsonObject();
		userKeys.addProperty("key", "AQID");
		userKeys.addProperty("ecdhPrivateKey", "AQID");
		userKeys.addProperty("ecdsaPrivateKey", "BAUG");
		var byAccountKey = new JWEObject(new JWEHeader.Builder(JWEAlgorithm.PBES2_HS512_A256KW, EncryptionMethod.A256GCM).build(), new Payload(userKeys.toString()));
		byAccountKey.encrypt(new PasswordBasedEncrypter("correct horse", 16, 1000));
		var device = p384();
		var wrongKey = JWEObject.parse(byAccountKey.serialize());

		var unlocked = HubLoginHelper.decryptWithAccountKey(byAccountKey, "correct horse".toCharArray());
		var forDevice = JWEObject.parse(HubLoginHelper.encryptForDevice(unlocked, (ECPublicKey) device.getPublic()).serialize());
		forDevice.decrypt(new ECDHDecrypter((ECPrivateKey) device.getPrivate()));

		assertEquals(userKeys, unlocked);
		assertEquals(userKeys.toString(), forDevice.getPayload().toString());
		assertEquals("org.cryptomator.hub.deviceKey", forDevice.getHeader().getKeyID());
		assertThrows(IOException.class, () -> HubLoginHelper.decryptWithAccountKey(wrongKey, "wrong".toCharArray()));
	}
}
