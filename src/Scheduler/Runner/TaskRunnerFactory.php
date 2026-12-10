<?php
	
	namespace Quellabs\Canvas\Scheduler\Runner;
	
	use Psr\Log\LoggerInterface;
	
	/**
	 * Chooses the runner for a task, based on its timeout.
	 */
	class TaskRunnerFactory {
		
		/**
		 * Creates the runner for the given timeout.
		 * @param int $timeout The timeout value in seconds (0 means no timeout)
		 * @param LoggerInterface $logger Logger instance for the timeout strategy
		 * @return TaskRunnerInterface The created timeout strategy instance
		 */
		public static function create(int $timeout, LoggerInterface $logger): TaskRunnerInterface {
			// Return no-timeout strategy when timeout is disabled (0 seconds)
			if ($timeout == 0) {
				return new StrategyNoTimeout($logger);
			}
			
			// Only a separate process can always be stopped: a signal handler's
			// exception can be caught by the task, and can't interrupt a
			// blocked database call.
			return new StrategyTimeout($timeout, $logger);
		}
	}