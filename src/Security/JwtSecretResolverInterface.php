<?php

	namespace Quellabs\Canvas\Security;

	/**
	 * Supplies the HS256 secret for a token's 'kid' header, so JwtAuthenticationAspect
	 * can verify tokens signed with per-client secrets instead of one shared secret.
	 * Configured as a class-string through the aspect's secretResolver parameter or
	 * the secret_resolver key in config/jwt.php, and built by the DI container.
	 */
	interface JwtSecretResolverInterface {

		/**
		 * Returns the secret for a key id, or null when the key id is unknown or revoked.
		 * The secret must be at least 32 bytes long.
		 * @param string $keyId The token header's 'kid' value
		 * @return string|null
		 */
		public function resolve(string $keyId): ?string;
	}
