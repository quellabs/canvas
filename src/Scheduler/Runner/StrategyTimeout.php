<?php
	
	namespace Quellabs\Canvas\Scheduler\Runner;
	
	use Psr\Log\LoggerInterface;
	use Quellabs\Contracts\Scheduler\JobInterface;
	use Quellabs\Contracts\Scheduler\TaskException;
	use Quellabs\Contracts\Scheduler\TaskTimeoutException;
	use Quellabs\Support\ComposerUtils;
	
	/**
	 * Runner strategy that executes jobs in separate processes with configurable timeouts.
	 * Isolates job execution by creating temporary PHP scripts that run in separate
	 * processes, allowing for proper timeout handling and process termination when
	 * jobs exceed their allocated time. The job is resolved fresh inside the subprocess
	 * via the DI container rather than serialized, since real jobs commonly carry
	 * WeakMap-backed services (e.g. the EntityManager) that serialize() refuses outright.
	 */
	class StrategyTimeout implements TaskRunnerInterface {
		
		/**
		 * Signal numbers, as the SIG* constants only exist with pcntl loaded.
		 */
		private const int SIGNAL_TERMINATE = 15;
		private const int SIGNAL_KILL = 9;
		
		/**
		 * @var int Maximum execution time in seconds
		 */
		private int $timeout;
		
		/**
		 * Logger instance for recording timeout events and errors
		 * @var LoggerInterface
		 */
		private LoggerInterface $logger;
		
		/**
		 * Constructor - initializes the strategy with a timeout and logger instance.
		 * @param int $timeout Maximum execution time in seconds
		 * @param LoggerInterface $logger Logger for debugging and error reporting
		 */
		public function __construct(int $timeout, LoggerInterface $logger) {
			$this->timeout = $timeout;
			$this->logger = $logger;
		}
		
		/**
		 * Executes a job with a specified timeout in a separate process.
		 * Creates a temporary script that resolves and runs the job by class name,
		 * starts a new process to execute it, and monitors the process until completion
		 * or timeout.
		 * @param JobInterface $job The job to execute
		 * @throws TaskTimeoutException If the job exceeds the timeout
		 * @throws TaskException If the job fails to execute or start
		 */
		public function run(JobInterface $job): void {
			$tempScript = $this->createJobScript($job);
			$outputFile = tempnam(sys_get_temp_dir(), 'job_out_');
			$errorFile = tempnam(sys_get_temp_dir(), 'job_err_');
			
			try {
				$this->runScript($tempScript, get_class($job), $outputFile, $errorFile);
			} finally {
				@unlink($tempScript);
				@unlink($outputFile);
				@unlink($errorFile);
			}
		}
		
		/**
		 * Creates a temporary PHP script that executes the given job.
		 * The script only carries the job's class name; it boots a fresh Kernel
		 * and resolves the job through the DI container inside the subprocess,
		 * instead of serializing the live object graph, which fails outright for
		 * any job whose dependencies hold a WeakMap (e.g. the EntityManager).
		 * @param JobInterface $job The job to run in the subprocess
		 * @return string Path to the created temporary script
		 */
		private function createJobScript(JobInterface $job): string {
			// Determine the autoload-directory (composer)
			$autoloadPath = ComposerUtils::getProjectRoot() . "/vendor/autoload.php";

			// Create a temporary file for the script
			$tempScript = tempnam(sys_get_temp_dir(), 'job_');

			// Encode the class name for safe inclusion in the script
			$encodedJobClass = base64_encode(get_class($job));

			// Generate the PHP script content
			$scriptContent = <<<PHP
<?php
	require_once '$autoloadPath';

	try {
	    // Resolve a fresh instance through the DI container rather than
	    // unserializing the original object, which can't survive a WeakMap-backed
	    // dependency (e.g. the EntityManager) crossing the process boundary
	    \$jobClass = base64_decode('{$encodedJobClass}');
	    \$job = (new \Quellabs\Canvas\Kernel())->getDependencyInjector()->make(\$jobClass);
	    \$job->handle();
	    exit(0); // Success exit code
	} catch (Throwable \$e) {
	    // Write error to stderr and exit with failure code — catching
	    // Throwable rather than Exception so a TypeError or other Error
	    // (a sibling of Exception, not a subclass, since PHP 7) still
	    // produces this clean message instead of an uncaught-error dump
	    fwrite(STDERR, \$e->getMessage() . PHP_EOL);
	    exit(1);
	}
PHP;

			// Write the script content to the temporary file
			file_put_contents($tempScript, $scriptContent);
			return $tempScript;
		}
		
		/**
		 * Runs the script in a subprocess until it completes or times out.
		 * Output goes through files because reading a pipe can block, and on
		 * Windows always does, which would defeat the timeout.
		 * @param string $script Path to the script file to execute
		 * @param string $jobClass Job class name for error reporting
		 * @param string $outputFile File that receives the job's stdout
		 * @param string $errorFile File that receives the job's stderr
		 * @return void
		 * @throws TaskTimeoutException If the job exceeds the timeout
		 * @throws TaskException If the job fails to start or execute
		 */
		private function runScript(string $script, string $jobClass, string $outputFile, string $errorFile): void {
			// An array command starts PHP without a shell in between, so
			// terminating the process terminates the job itself.
			$process = proc_open([PHP_BINARY, $script], [
				0 => ['file', PHP_OS_FAMILY === 'Windows' ? 'NUL' : '/dev/null', 'r'],
				1 => ['file', $outputFile, 'a'],
				2 => ['file', $errorFile, 'a'],
			], $pipes);
			
			if (!is_resource($process)) {
				throw new TaskException("Failed to start subprocess for job {$jobClass}");
			}
			
			try {
				$exitCode = $this->waitForExit($process, $jobClass);
			} finally {
				proc_close($process);
				$this->forwardOutput($outputFile, $errorFile);
			}
			
			$output = (string)file_get_contents($outputFile);
			
			if ($output !== '') {
				$this->logger->debug("Job {$jobClass} output: {$output}");
			}
			
			if ($exitCode !== 0) {
				$errorOutput = (string)file_get_contents($errorFile);
				$errorMessage = $errorOutput !== '' ? $errorOutput : "Job exited with code {$exitCode}";
				throw new TaskException("Job {$jobClass} failed: {$errorMessage}");
			}
		}
		
		/**
		 * Waits for the process to finish, terminating it when the timeout passes.
		 * @param resource $process Process handle from proc_open
		 * @param string $jobClass Job class name for error reporting
		 * @return int The process's exit code
		 * @throws TaskTimeoutException If the job exceeds the timeout
		 */
		private function waitForExit($process, string $jobClass): int {
			$deadline = microtime(true) + $this->timeout;
			$status = proc_get_status($process);
			
			while ($status['running']) {
				if (microtime(true) >= $deadline) {
					$this->terminateProcess($process);
					throw new TaskTimeoutException("Job {$jobClass} timed out after {$this->timeout} seconds");
				}
				
				usleep(100000); // 100ms
				$status = proc_get_status($process);
			}
			
			return $status['exitcode'];
		}
		
		/**
		 * Terminates a running process, forcibly if it has not stopped after a second.
		 * @param resource $process Process handle from proc_open
		 * @return void
		 */
		private function terminateProcess($process): void {
			proc_terminate($process, self::SIGNAL_TERMINATE);
			sleep(1);
			
			if (proc_get_status($process)['running']) {
				proc_terminate($process, self::SIGNAL_KILL);
			}
		}
		
		/**
		 * Copies the job's output to this process's own, as if it ran here.
		 * @param string $outputFile File holding the job's stdout
		 * @param string $errorFile File holding the job's stderr
		 * @return void
		 */
		protected function forwardOutput(string $outputFile, string $errorFile): void {
			if (PHP_SAPI !== 'cli') {
				return;
			}
			
			copy($outputFile, 'php://stdout');
			copy($errorFile, 'php://stderr');
		}
	}
