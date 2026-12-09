<?php

	namespace Quellabs\Canvas\Security;

	/**
	 * Claims and key id of a token JwtAuthenticationAspect has verified.
	 */
	class ValidatedJwt {

		/** @var array<string, mixed> Verified claims. */
		private array $payload;

		/** @var string|null The header's 'kid', or null when the token has none. */
		private ?string $keyId;

		/**
		 * ValidatedJwt constructor
		 * @param array<string, mixed> $payload
		 * @param string|null $keyId
		 */
		public function __construct(array $payload, ?string $keyId) {
			$this->payload = $payload;
			$this->keyId = $keyId;
		}

		/**
		 * Returns the verified claims.
		 * @return array<string, mixed>
		 */
		public function getPayload(): array {
			return $this->payload;
		}

		/**
		 * Returns the header's 'kid', or null when the token has none.
		 * @return string|null
		 */
		public function getKeyId(): ?string {
			return $this->keyId;
		}
	}
