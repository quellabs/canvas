<?php

	namespace Quellabs\Canvas\Sculpt;

	use Quellabs\AnnotationReader\AnnotationReader;
	use Quellabs\Canvas\Annotations\Route;
	use Quellabs\Canvas\Cache\Drivers\FileCache;
	use Quellabs\Canvas\Kernel;
	use Quellabs\Canvas\Routing\AnnotationResolver;
	use Quellabs\Contracts\Cache\CacheInterface;
	use Quellabs\Sculpt\ConfigurationManager;
	use Quellabs\Sculpt\Contracts\CommandBase;

	class RoutesCacheClearCommand extends CommandBase {

		/**
		 * Returns the signature of this command
		 * @return string
		 */
		public function getSignature(): string {
			return "routes:clear-cache";
		}

		/**
		 * Returns a brief description of what this command is for
		 * @return string
		 */
		public function getDescription(): string {
			return "Clear routing cache";
		}

		/**
		 * Removes the cached route annotations and the compiled routes
		 * @param ConfigurationManager $config
		 * @return int
		 */
		public function execute(ConfigurationManager $config): int {
			$this->annotationReader()->clearCacheByAnnotationClass(Route::class);

			// Flushed through the cache that stores them, so the location always matches
			if (!$this->routeCache()->flush()) {
				$this->output->error("Could not clear the compiled routes");
				return 1;
			}

			$this->output->success("Routes cache cleared");

			return 0;
		}

		/**
		 * The application's annotation reader, configured with its cache path
		 * @return AnnotationReader
		 */
		protected function annotationReader(): AnnotationReader {
			return (new Kernel())->getAnnotationsReader();
		}

		/**
		 * The cache AnnotationResolver stores the compiled routes in
		 * @return CacheInterface
		 */
		protected function routeCache(): CacheInterface {
			return new FileCache(AnnotationResolver::ROUTE_CACHE_NAMESPACE);
		}
	}
