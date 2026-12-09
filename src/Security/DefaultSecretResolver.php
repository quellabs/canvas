<?php

	namespace Quellabs\Canvas\Security;

	/**
	 * The default JwtSecretResolverInterface: one shared secret for every token,
	 * whatever its 'kid'. JwtAuthenticationAspect passes it the secret from its
	 * secret annotation argument or config/jwt.php.
	 */
	class DefaultSecretResolver implements JwtSecretResolverInterface {

		/** @var int Minimum secret length in bytes, HS256's own key-size recommendation (RFC 2104/7518). */
		public const int MIN_SECRET_BYTES = 32;

		/** @var string The shared secret. */
		private string $secret;

		/**
		 * DefaultSecretResolver constructor
		 * @param string $secret The shared secret
		 * @throws \RuntimeException When the secret is empty or shorter than MIN_SECRET_BYTES.
		 */
		public function __construct(string $secret) {
			self::assertUsableSecret($secret);

			$this->secret = $secret;
		}

		/**
		 * Returns the shared secret, for any key id.
		 * @param string|null $keyId Ignored
		 * @return string
		 */
		public function resolve(?string $keyId): string {
			return $this->secret;
		}

		/**
		 * Rejects a secret too weak to verify HS256 tokens with.
		 * @param string $secret
		 * @return void
		 * @throws \RuntimeException When the secret is empty or shorter than MIN_SECRET_BYTES.
		 */
		public static function assertUsableSecret(string $secret): void {
			// A missing secret means every token would be validated against an empty key,
			// which is a critical misconfiguration; fail hard rather than silently
			if ($secret === '') {
				throw new \RuntimeException(
					"JWT secret is not configured. Set 'secret' in config/jwt.local.php."
				);
			}

			// A short secret is brute-forceable offline against any captured token
			if (strlen($secret) < self::MIN_SECRET_BYTES) {
				throw new \RuntimeException(
					'JWT secret must be at least 32 bytes long for HS256. Generate one with, e.g., bin2hex(random_bytes(32)).'
				);
			}
		}
	}
