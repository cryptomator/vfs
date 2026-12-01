package org.cryptomator.vfs.test;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.nimbusds.jose.EncryptionMethod;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWEAlgorithm;
import com.nimbusds.jose.JWEHeader;
import com.nimbusds.jose.JWEObject;
import com.nimbusds.jose.Payload;
import com.nimbusds.jose.crypto.ECDHDecrypter;
import com.nimbusds.jose.crypto.ECDHEncrypter;
import com.nimbusds.jose.crypto.PasswordBasedDecrypter;
import io.github.coffeelibs.tinyoauth2client.TinyOAuth2;
import org.cryptomator.vfs.middleware.uvf.encryption.VaultUnlocker;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.io.InterruptedIOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.SecureRandom;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.text.ParseException;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.function.Supplier;

/**
 * Unlocks a Hub-managed vault: logs in at the Hub's identity provider, registers this tool as a device on first use, and fetches the vault's member key.
 * <p>
 * Hub stores the user's private key encrypted for every registered device and the vault's member key encrypted for every user. A vault is Hub-managed if the
 * protected header of its {@code vault.uvf} names the Hub's canonical URL of the file, from which the API base and the vault id are derived.
 *
 * @implNote The device key pair and the device id are hard-coded test values shared by every user of this tool, so a Hub only ever sees one "vfs-test" device
 * per account. Registration needs the account key (the setup code), read from {@value #ACCOUNT_KEY_ENV} or prompted on the console.
 */
final class HubLoginHelper {

	static final String CANONICAL_HEADER = "org.cryptomator.hub.canonical";
	static final String DEVICE_ID = "00000000-0000-0000-0000-000000000000";
	static final String DEVICE_NAME = "vfs-test";
	static final String ACCOUNT_KEY_ENV = "VFS_HUB_ACCOUNT_KEY";
	private static final Logger LOG = LoggerFactory.getLogger(HubLoginHelper.class);
	private static final Duration REQ_TIMEOUT = Duration.ofSeconds(10);
	private static final String JWE_KEY_FIELD = "key"; // every Hub key JWE carries its key base64-encoded in this field
	private static final String DEVICE_KEY_KID = "org.cryptomator.hub.deviceKey";
	// throwaway P-384 key pair, generated for this test tool and committed on purpose: it protects nothing but test vaults
	static final String DEVICE_PRIVATE_KEY_PKCS8 = "MIG2AgEAMBAGByqGSM49AgEGBSuBBAAiBIGeMIGbAgEBBDDy1S6hR+XOvpKdBLMRwWV3Vx8JU/Nv7F+Tna6EltTQi9VPTnaw9938D1oNZMjJJiWhZANiAAS2EkEYL+hDUuXg+/7wf3O8jQ2/HJ6yj/BwpacsnpgOJYBguYf3bIzzbgjs3VninodqM5tVDlfePUp+sy47y56pJ6Y77CrewTsGefJ1lyDea4x8EtZE01HE4ClXT+HHKCY=";
	static final String DEVICE_PUBLIC_KEY_SPKI = "MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEthJBGC/oQ1Ll4Pv+8H9zvI0Nvxyeso/wcKWnLJ6YDiWAYLmH92yM824I7N1Z4p6HajObVQ5X3j1KfrMuO8ueqSemO+wq3sE7BnnydZcg3muMfBLWRNNRxOApV0/hxygm";

	private final URI apiBase; // ends with a slash
	private final String vaultId;
	private final HttpClient http;
	private final Supplier<char[]> accountKeyPrompt;
	private final ECPrivateKey devicePrivateKey;
	private final ECPublicKey devicePublicKey;

	HubLoginHelper(URI apiBase, String vaultId, HttpClient http, Supplier<char[]> accountKeyPrompt) {
		this.apiBase = apiBase;
		this.vaultId = vaultId;
		this.http = http;
		this.accountKeyPrompt = accountKeyPrompt;
		this.devicePrivateKey = decodePrivateKey(DEVICE_PRIVATE_KEY_PKCS8);
		this.devicePublicKey = decodePublicKey(DEVICE_PUBLIC_KEY_SPKI);
	}

	/**
	 * Inspects a {@code vault.uvf} file for Hub management.
	 *
	 * @param vaultUvf the contents of the {@code vault.uvf} file
	 * @return a helper for the Hub named in the file's protected header, or {@code null} if the vault is not Hub-managed
	 * @throws IOException if the file is not a JSON-serialized JWE
	 */
	static @Nullable HubLoginHelper forVault(byte[] vaultUvf) throws IOException {
		var canonical = canonicalUrl(vaultUvf);
		if (canonical == null) {
			return null;
		}
		var location = HubVaultLocation.parse(canonical);
		var http = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).connectTimeout(REQ_TIMEOUT).build();
		return new HubLoginHelper(location.apiBase(), location.vaultId(), http, HubLoginHelper::readAccountKey);
	}

	// the canonical URL from the protected header, or null if there is none
	static @Nullable String canonicalUrl(byte[] vaultUvf) throws IOException {
		try {
			var json = JsonParser.parseString(new String(vaultUvf, StandardCharsets.UTF_8)).getAsJsonObject();
			var protectedHeader = Base64.getUrlDecoder().decode(json.get("protected").getAsString());
			var header = JsonParser.parseString(new String(protectedHeader, StandardCharsets.UTF_8)).getAsJsonObject();
			return header.has(CANONICAL_HEADER) ? header.get(CANONICAL_HEADER).getAsString() : null;
		} catch (RuntimeException e) {
			throw new IOException("vault.uvf is not a JSON-serialized JWE", e);
		}
	}

	/**
	 * The API base URL and vault id encoded in the canonical URL {@code {apiBase}/vaults/{vaultId}/uvf/vault.uvf}.
	 *
	 * @param apiBase the Hub's {@code /api/} URL, ending with a slash
	 * @param vaultId the vault's id
	 */
	record HubVaultLocation(URI apiBase, String vaultId) {

		private static final String SUFFIX = "/uvf/vault.uvf";
		private static final String VAULTS = "/vaults/";

		static HubVaultLocation parse(String canonicalUrl) throws IOException {
			int vaults = canonicalUrl.lastIndexOf(VAULTS);
			if (!canonicalUrl.endsWith(SUFFIX) || vaults < 0) {
				throw new IOException("Unexpected canonical vault URL " + canonicalUrl);
			}
			var apiBase = URI.create(canonicalUrl.substring(0, vaults + 1));
			var vaultId = canonicalUrl.substring(vaults + VAULTS.length(), canonicalUrl.length() - SUFFIX.length());
			return new HubVaultLocation(apiBase, vaultId);
		}
	}

	/**
	 * Creates an unlocker that fetches the vault's member key from Hub, logging in and registering the device as needed.
	 *
	 * @param csprng secure random for cryptographic operations
	 * @return the unlocker
	 */
	VaultUnlocker unlocker(SecureRandom csprng) {
		return lockedVault -> lockedVault.unlock(fetchMemberKey(), csprng);
	}

	// the JDK's EC and AES key objects cannot be wiped, so the user key and member key simply go out of scope here; acceptable for a test tool
	private SecretKey fetchMemberKey() throws IOException {
		var config = fetchConfig();
		var bearerToken = login(config);
		var userKey = fetchUserKey(bearerToken);
		var accessToken = get("vaults/" + vaultId + "/access-token", bearerToken, "Hub-Device-ID", DEVICE_ID);
		return switch (accessToken.statusCode()) {
			case 200 -> decryptMemberKey(parseJwe(accessToken.body()), userKey);
			case 402 -> throw new IOException("Hub license expired or seats exceeded");
			case 403 -> throw new IOException("Not a member of vault " + vaultId);
			case 410 -> throw new IOException("Vault " + vaultId + " is archived");
			case 449 -> throw new IOException("Hub account not initialized yet, complete the setup in the Hub web app first");
			default -> throw unexpected(accessToken);
		};
	}

	// the user's private key, stored in Hub encrypted for this device; registers the device if Hub does not know it yet
	private ECPrivateKey fetchUserKey(String bearerToken) throws IOException {
		var device = get("devices/" + DEVICE_ID, bearerToken);
		return switch (device.statusCode()) {
			case 200 -> decryptUserKey(parseJwe(json(device).get("userPrivateKey").getAsString()), devicePrivateKey);
			case 404 -> registerDevice(bearerToken);
			default -> throw unexpected(device);
		};
	}

	// re-encrypts the user's private keys, unlocked with the account key, for the device key and stores the device in Hub
	private ECPrivateKey registerDevice(String bearerToken) throws IOException {
		LOG.info("Registering device {} ({}) with Hub", DEVICE_NAME, DEVICE_ID);
		var me = get("users/me", bearerToken);
		if (me.statusCode() != 200) {
			throw unexpected(me);
		}
		var encryptedUserKeys = json(me).get("privateKeys");
		if (encryptedUserKeys == null) {
			throw new IOException("Hub account not initialized yet, complete the setup in the Hub web app first");
		}
		var accountKey = accountKeyPrompt.get();
		JsonObject userKeys;
		try {
			userKeys = decryptWithAccountKey(parseJwe(encryptedUserKeys.getAsString()), accountKey);
		} finally {
			Arrays.fill(accountKey, '\0');
		}
		var forDevice = encryptForDevice(userKeys, devicePublicKey);
		var dto = new JsonObject();
		dto.addProperty("id", DEVICE_ID);
		dto.addProperty("name", DEVICE_NAME);
		dto.addProperty("type", "DESKTOP");
		dto.addProperty("publicKey", DEVICE_PUBLIC_KEY_SPKI);
		dto.addProperty("userPrivateKey", forDevice.serialize());
		dto.addProperty("creationTime", Instant.now().toString());
		var put = send(HttpRequest.newBuilder(apiBase.resolve("devices/" + DEVICE_ID)).PUT(HttpRequest.BodyPublishers.ofString(dto.toString())).header("Content-Type", "application/json"), bearerToken);
		switch (put.statusCode()) {
			case 201 -> LOG.info("Device registered");
			case 409 -> throw new IOException("Device id " + DEVICE_ID + " is already registered for another Hub account; remove it there first");
			default -> throw unexpected(put);
		}
		return decodePrivateKey(userKeys.get(JWE_KEY_FIELD).getAsString());
	}

	private HubConfig fetchConfig() throws IOException {
		var response = send(HttpRequest.newBuilder(apiBase.resolve("config")).GET(), null);
		if (response.statusCode() != 200) {
			throw unexpected(response);
		}
		var json = json(response);
		return new HubConfig(json.get("keycloakClientIdCryptomator").getAsString(), URI.create(json.get("keycloakAuthEndpoint").getAsString()), URI.create(json.get("keycloakTokenEndpoint").getAsString()));
	}

	private record HubConfig(String clientId, URI authEndpoint, URI tokenEndpoint) {}

	// authorization code flow with PKCE and a loopback redirect, as Keycloak's "cryptomator" client is configured for
	private String login(HubConfig config) throws IOException {
		try {
			var response = TinyOAuth2.client(config.clientId()).withTokenEndpoint(config.tokenEndpoint()).withRequestTimeout(REQ_TIMEOUT).authorizationCodeGrant(config.authEndpoint()).authorize(http, uri -> LOG.info("Log in to Hub in your browser: {}", uri));
			if (response.statusCode() != 200) {
				throw new IOException("Hub login failed with status " + response.statusCode());
			}
			return json(response).get("access_token").getAsString();
		} catch (InterruptedException e) {
			Thread.currentThread().interrupt();
			throw new InterruptedIOException("Hub login interrupted");
		}
	}

	// --- JWE handling, package-private for tests ---

	static JsonObject decryptWithAccountKey(JWEObject jwe, char[] accountKey) throws IOException {
		try {
			jwe.decrypt(new PasswordBasedDecrypter(new String(accountKey)));
			return JsonParser.parseString(jwe.getPayload().toString()).getAsJsonObject();
		} catch (JOSEException e) {
			throw new IOException("Wrong account key", e);
		}
	}

	static JWEObject encryptForDevice(JsonObject userKeys, ECPublicKey devicePublicKey) throws IOException {
		try {
			var header = new JWEHeader.Builder(JWEAlgorithm.ECDH_ES, EncryptionMethod.A256GCM).keyID(DEVICE_KEY_KID).build();
			var jwe = new JWEObject(header, new Payload(userKeys.toString()));
			jwe.encrypt(new ECDHEncrypter(devicePublicKey));
			return jwe;
		} catch (JOSEException e) {
			throw new IOException("Cannot encrypt user keys for the device", e);
		}
	}

	static ECPrivateKey decryptUserKey(JWEObject jwe, ECPrivateKey devicePrivateKey) throws IOException {
		return decodePrivateKey(decryptKeyField(jwe, devicePrivateKey, "user key"));
	}

	static SecretKey decryptMemberKey(JWEObject jwe, ECPrivateKey userPrivateKey) throws IOException {
		var raw = Base64.getDecoder().decode(decryptKeyField(jwe, userPrivateKey, "member key"));
		try {
			return new SecretKeySpec(raw, "AES");
		} finally {
			Arrays.fill(raw, (byte) 0);
		}
	}

	private static String decryptKeyField(JWEObject jwe, ECPrivateKey privateKey, String what) throws IOException {
		try {
			jwe.decrypt(new ECDHDecrypter(privateKey));
			var payload = JsonParser.parseString(jwe.getPayload().toString()).getAsJsonObject();
			if (!payload.has(JWE_KEY_FIELD)) {
				throw new IOException("Hub " + what + " JWE carries no \"" + JWE_KEY_FIELD + "\"");
			}
			return payload.get(JWE_KEY_FIELD).getAsString();
		} catch (JOSEException | RuntimeException e) {
			throw new IOException("Cannot decrypt Hub " + what, e);
		}
	}

	static JWEObject parseJwe(String compact) throws IOException {
		try {
			return JWEObject.parse(compact.trim());
		} catch (ParseException e) {
			throw new IOException("Hub returned a malformed JWE", e);
		}
	}

	static ECPrivateKey decodePrivateKey(String pkcs8Base64) {
		try {
			return (ECPrivateKey) KeyFactory.getInstance("EC").generatePrivate(new PKCS8EncodedKeySpec(Base64.getDecoder().decode(pkcs8Base64)));
		} catch (GeneralSecurityException | ClassCastException | IllegalArgumentException e) {
			throw new IllegalStateException("Malformed EC private key", e);
		}
	}

	static ECPublicKey decodePublicKey(String spkiBase64) {
		try {
			return (ECPublicKey) KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(spkiBase64)));
		} catch (GeneralSecurityException | ClassCastException | IllegalArgumentException e) {
			throw new IllegalStateException("Malformed EC public key", e);
		}
	}

	// --- HTTP plumbing ---

	private HttpResponse<String> get(String relativePath, String bearerToken, String... headers) throws IOException {
		var builder = HttpRequest.newBuilder(apiBase.resolve(relativePath)).GET();
		if (headers.length > 0) {
			builder.headers(headers);
		}
		return send(builder, bearerToken);
	}

	private HttpResponse<String> send(HttpRequest.Builder request, @Nullable String bearerToken) throws IOException {
		request.timeout(REQ_TIMEOUT);
		if (bearerToken != null) {
			request.header("Authorization", "Bearer " + bearerToken);
		}
		try {
			var response = http.send(request.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
			LOG.debug("{} {} -> {}", response.request().method(), response.request().uri(), response.statusCode());
			return response;
		} catch (InterruptedException e) {
			Thread.currentThread().interrupt();
			throw new InterruptedIOException("Hub request interrupted");
		}
	}

	private static JsonObject json(HttpResponse<String> response) throws IOException {
		try {
			return JsonParser.parseString(response.body()).getAsJsonObject();
		} catch (RuntimeException e) {
			throw new IOException("Hub returned malformed JSON for " + response.request().uri(), e);
		}
	}

	private static IOException unexpected(HttpResponse<?> response) {
		return new IOException("Unexpected response " + response.statusCode() + " for " + response.request().method() + " " + response.request().uri());
	}

	private static char[] readAccountKey() {
		var fromEnv = System.getenv(ACCOUNT_KEY_ENV);
		if (fromEnv != null) {
			return fromEnv.toCharArray();
		}
		var console = System.console();
		if (console == null) {
			throw new IllegalStateException("No console available, set " + ACCOUNT_KEY_ENV);
		}
		return console.readPassword("Hub account key: ");
	}
}
