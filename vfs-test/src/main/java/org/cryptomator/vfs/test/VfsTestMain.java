package org.cryptomator.vfs.test;

import org.cryptomator.cryptolib.api.UvfKeyEncryptionKey;
import org.cryptomator.cryptolib.api.UvfRecoveryKey;
import org.cryptomator.cryptolib.api.UvfUnlockedVault;
import org.cryptomator.jfuse.api.Fuse;
import org.cryptomator.jfuse.api.FuseMountFailedException;
import org.cryptomator.vfs.api.VfsFileSystem;
import org.cryptomator.vfs.backend.nio.NioVfsFileSystem;
import org.cryptomator.vfs.frontend.fuse.FuseVfsOperations;
import org.cryptomator.vfs.middleware.uvf.shortening.ShorteningFileSystem;
import org.cryptomator.vfs.middleware.uvf.encryption.UvfFileSystem;
import org.cryptomator.vfs.middleware.uvf.encryption.VaultUnlocker;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.TimeoutException;

/**
 * Mounts an encrypted vault directory through the NIO backend, file name shortening and UVF middleware, and FUSE frontend.
 */
public final class VfsTestMain {

	private static final Logger LOG = LoggerFactory.getLogger(VfsTestMain.class);
	private static final String PASSWORD_ENV = "VFS_VAULT_PASSWORD";
	private static final String MOUNT_FLAGS_ENV = "VFS_MOUNT_FLAGS";
	private static final String VAULT_CONFIG_FILE = "vault.uvf";
	private static final String VAULT_DATA_DIR = "d";
	private static final int NAME_SHORTENING_THRESHOLD = ShorteningFileSystem.RECOMMENDED_THRESHOLD;

	public static void main(String[] args) throws Exception {
		if (args.length < 2 || args.length > 3) {
			printUsage();
			return;
		}

		var vaultDir = Path.of(args[0]).toAbsolutePath().normalize();
		var mountPoint = Path.of(args[1]).toAbsolutePath().normalize();
		var libraryPath = args.length == 3 ? args[2] : null;

		if (!Files.isDirectory(vaultDir)) {
			throw new IllegalArgumentException("Vault directory does not exist: " + vaultDir);
		}
		if (!Files.isDirectory(mountPoint)) {
			throw new IllegalArgumentException("Mount point does not exist: " + mountPoint);
		}

		var backend = new NioVfsFileSystem(vaultDir);
		var ciphertextLoggingMiddleware = new LoggingVfsFileSystem("ciphertext", backend);
		// the shortening layer sits below UVF and is built before vault.uvf can be read, so its threshold is fixed: new vaults get it, other vaults are refused
		var shorteningMiddleware = new ShorteningFileSystem(ciphertextLoggingMiddleware, NAME_SHORTENING_THRESHOLD, true);
		var csprng = new SecureRandom(); // getInstanceStrong() may block on headless Linux, and the default is a CSPRNG as well
		var vaultConfig = vaultDir.resolve(VAULT_CONFIG_FILE);
		boolean createNewVault = Files.notExists(vaultConfig) && Files.notExists(vaultDir.resolve(VAULT_DATA_DIR));

		var builder = Fuse.builder();
		if (libraryPath != null && !libraryPath.isBlank()) {
			builder.setLibraryPath(libraryPath);
		}

		try (var uvfMiddleware = createNewVault ? initializeVault(shorteningMiddleware, readPassword(), csprng) : UvfFileSystem.create(shorteningMiddleware, requireShorteningThreshold(unlocker(vaultConfig, csprng)));
			 var fuse = builder.build(new FuseVfsOperations(new LoggingVfsFileSystem("cleartext", uvfMiddleware), builder.errno()))) {
			Runtime.getRuntime().addShutdownHook(new Thread(() -> closeQuietly(fuse), "vfs-test-shutdown"));
			LOG.info("Mounting {} at {}", vaultDir, mountPoint);
			fuse.mount("vfs-test", mountPoint, mountFlags());
			LOG.info("Enter anything to unmount...");
			System.in.read();
		} catch (FuseMountFailedException | TimeoutException e) {
			LOG.error("Un/Mounting failed. ", e);
			System.exit(1);
		} catch (IOException e) {
			LOG.error("Failed to create mirror", e);
			System.exit(1);
		}
	}

	private static void printUsage() {
		LOG.info("Usage: VfsTestMain <vaultDir> <mountPoint> [fuseLibraryPath]");
		LOG.info("Opens the vault in <vaultDir>, or creates a new one if neither {} nor {}/ exist yet.", VAULT_CONFIG_FILE, VAULT_DATA_DIR);
		LOG.info("The vault password is read from the {} environment variable or prompted on the console.", PASSWORD_ENV);
		LOG.info("Hub-managed vaults are unlocked through the Hub instead; registering this tool as a device needs the account key from {} or the console.", HubLoginHelper.ACCOUNT_KEY_ENV);
	}

	// Hub-managed vaults are unlocked with the member key fetched from Hub, all others with a password
	private static VaultUnlocker unlocker(Path vaultConfig, SecureRandom csprng) throws IOException {
		var hub = HubLoginHelper.forVault(Files.readAllBytes(vaultConfig));
		return hub != null ? hub.unlocker(csprng) : VaultUnlocker.withPassword(readPassword(), csprng);
	}

	// refuses vaults whose names were shortened with a different threshold than the one of the shortening layer, as their long names would not map back
	private static VaultUnlocker requireShorteningThreshold(VaultUnlocker unlocker) {
		return lockedVault -> {
			var vault = unlocker.unlock(lockedVault);
			int threshold = vault.nameShorteningThreshold();
			if (threshold != NAME_SHORTENING_THRESHOLD) {
				vault.destroy();
				throw new IOException("Unsupported nameShorteningThreshold " + threshold + ", only vaults with " + NAME_SHORTENING_THRESHOLD + " are supported");
			}
			return vault;
		};
	}

	// creates a password-protected vault with a throwaway recovery key, which is only logged, this is a test tool
	private static UvfFileSystem initializeVault(VfsFileSystem delegate, String password, SecureRandom csprng) throws IOException {
		var recoveryKeyPair = UvfRecoveryKey.generate(csprng);
		var vault = UvfUnlockedVault.create(csprng, UvfKeyEncryptionKey.password(password), recoveryKeyPair, NAME_SHORTENING_THRESHOLD);
		var recoveryKey = Base64.getEncoder().encodeToString(recoveryKeyPair.privateKey().getEncoded());
		LOG.warn("Creating a new vault. Recovery key (PKCS#8, base64, not stored anywhere else): {}", recoveryKey);
		return UvfFileSystem.initialize(delegate, vault);
	}

	// single-threaded; on macOS the same macFUSE flags as Cryptomator (kernel-side permission checks, no AppleDouble sidecars), which cut Finder's
	// per-interaction call storm by roughly 8x; additional flags can be supplied via the environment
	private static String[] mountFlags() {
		var flags = new java.util.ArrayList<>(List.of("-s"));
		if (System.getProperty("os.name", "").toLowerCase(java.util.Locale.ROOT).contains("mac")) {
			flags.addAll(List.of("-oatomic_o_trunc", "-oauto_xattr", "-oauto_cache", "-onoappledouble", "-odefault_permissions"));
		}
		var extra = System.getenv(MOUNT_FLAGS_ENV);
		if (extra != null && !extra.isBlank()) {
			flags.addAll(List.of(extra.trim().split("\\s+")));
		}
		return flags.toArray(String[]::new);
	}

	private static String readPassword() {
		var fromEnv = System.getenv(PASSWORD_ENV);
		if (fromEnv != null) {
			return fromEnv;
		}
		var console = System.console();
		if (console == null) {
			throw new IllegalStateException("No console available, set " + PASSWORD_ENV);
		}
		return new String(console.readPassword("Vault password: "));
	}

	private static void closeQuietly(Fuse fuse) {
		try {
			fuse.close();
		} catch (Exception e) {
			System.err.println("Failed to close FUSE mount: " + e.getMessage());
		}
	}
}
