<?php

	namespace Quellabs\Canvas\Security;

	/**
	 * Supplies the HS256 secret JwtAuthenticationAspect verifies a token with,
	 * given the token header's 'kid'. DefaultSecretResolver, the default, returns
	 * one shared secret; an application can return a secret per key instead.
	 * Configured as a class-string through the aspect's secretResolver parameter or
	 * the secret_resolver key in config/jwt.php, and built by the DI container.
	 */
	interface JwtSecretResolverInterface {

		/**
		 * Returns the secret for a key id, or null to reject the token (unknown or revoked key).
		 * The secret must be at least 32 bytes long.
		 * @param string|null $keyId The token header's 'kid', or null when it has no nonempty string 'kid'
		 * @return string|null
		 */
		public function resolve(?string $keyId): ?string;
	}
