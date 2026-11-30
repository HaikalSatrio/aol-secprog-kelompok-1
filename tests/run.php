<?php
/**
 * Section 3 security test runner.
 *
 * Usage:
 *   php tests/run.php          # run everything, clean up afterwards
 *   php tests/run.php --keep   # keep tests/tmp for inspection
 *
 * Exit code 0 = all tests pass, 1 = at least one failure.
 */

declare(strict_types=1);

require __DIR__ . '/bootstrap.php';

ini_set('memory_limit', '256M');

fresh_dir(TEST_TMP . '/storage');
@mkdir(FIXTURES, 0777, true);

echo "ShopSecure - security tests (account recovery + profile/upload)\n";
echo str_repeat('=', 68) . "\n";

require __DIR__ . '/test_upload.php';
require __DIR__ . '/test_profile.php';
require __DIR__ . '/test_recovery.php';

$results = $GLOBALS['test_results'];
$total   = $results['pass'] + $results['fail'];

echo "\n" . str_repeat('=', 68) . "\n";
echo "RESULT: {$results['pass']}/{$total} passed";

if ($results['fail'] > 0) {
    echo ", {$results['fail']} FAILED\n\n";
    foreach ($results['failures'] as $failure) {
        echo " - {$failure}\n";
    }
    exit(1);
}

echo " - all green\n";

if (!in_array('--keep', $argv, true)) {
    fresh_dir(TEST_TMP . '/storage');
} else {
    echo "Artifacts kept in " . TEST_TMP . "\n";
}

exit(0);
