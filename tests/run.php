<?php

declare(strict_types=1);

use EvolutionCMS\Exceptions\ServiceActionException;
use EvolutionCMS\UserManager\Facades\UserManager;
use EvolutionCMS\UserManager\Providers\UserManagerServiceProvider;
use Illuminate\Database\SQLiteConnection;
use Illuminate\Events\Dispatcher;
use Illuminate\Support\Facades\Facade;
use PragmaRX\Google2FA\Google2FA;
use Zif91\Evo2fa\Factors;
use Zif91\Evo2fa\ManagerTwoFactorServiceProvider;
use Zif91\Evo2fa\ProtectedManager;

if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit;
}

require __DIR__.'/../vendor/autoload.php';
require __DIR__.'/fixtures.php';

function check(bool $ok, string $message): void
{
    if (!$ok) {
        throw new RuntimeException($message);
    }
}

function denied(Closure $attempt): void
{
    try {
        $attempt();
    } catch (ServiceActionException) {
        return;
    }
    throw new RuntimeException('Expected a denied login');
}

$db = new SQLiteConnection(new PDO('sqlite::memory:'), '', 'evo_');
$key = base64_encode(random_bytes(32));
putenv('EVO_2FA_KEY='.$key);
$app = evo();
Facade::setFacadeApplication($app);
$app->instance('db', new class($db) {
    public function __construct(private SQLiteConnection $db) {}
    public function connection() { return $this->db; }
});
$app->instance('events', new Dispatcher($app));
$app->instance('translator', new Lang());
(new UserManagerServiceProvider($app))->register();
UserManager::getFacadeRoot(); // exercise cached resolution
$provider = new ManagerTwoFactorServiceProvider($app);
$provider->register();
$provider->boot();
check(UserManager::getFacadeRoot() instanceof ProtectedManager, 'binding');
check($app['events']->hasListeners('evolution.OnManagerLoginFormRender'), 'form listener');

$factors = $app->make(Factors::class);
$factors->install();
$factors->install();
$otp = new class extends Google2FA {
    public function getTimestamp() { return 58000000; }
};
$factors = new Factors($db, $key, $otp);
$app->instance(Factors::class, $factors);
$secret = $otp->generateSecretKey();
$now = $otp->getTimestamp();
$previous = $otp->oathTotp($secret, $now - 1);
$current = $otp->oathTotp($secret, $now);
check(!$factors->consume(1, $current), 'unregistered');
check(!$factors->enroll(1, $secret, 'invalid', false), 'invalid enrollment');
check($factors->enroll(1, $secret, $previous, false), 'enrollment');
check(!$factors->enroll(1, $secret, $current, false), 'duplicate enrollment');
check(!str_contains($db->table('manager_totp')->value('secret'), $secret), 'encrypted at rest');
check(!$factors->consume(1, $previous), 'enrollment replay');

$data = ['username' => 'test', 'password' => 'test-password'];
denied(fn () => UserManager::login($data));
denied(fn () => UserManager::login($data + ['evo_otp' => [$current]], false));
denied(fn () => UserManager::login($data + ['context' => 'web', 'evo_otp' => $current]));
// UserManager 1.0.27 passes a fractional second to sleep on the first failure.
set_error_handler(static fn ($type, $message) => $type === E_DEPRECATED && str_contains($message, 'float 0.5'));
try {
    denied(fn () => UserManager::login(['password' => 'wrong', 'evo_otp' => $current] + $data));
} finally {
    restore_error_handler();
}
foreach (['hashLogin', 'tokenLogin', 'loginById'] as $method) {
    denied(fn () => UserManager::$method(['context' => 'web']));
}
function reachesSession(array $input): void
{
    try {
        UserManager::login($input);
    } catch (SessionBoundary) {
        return;
    }
    throw new RuntimeException('Expected original authProcess');
}
reachesSession($data + ['evo_otp' => $current]);
denied(fn () => UserManager::login($data + ['evo_otp' => $current]));
$app->backend = false;
reachesSession($data);
denied(fn () => UserManager::login($data + ['context' => 'mgr']));
denied(fn () => UserManager::loginById(['context' => 'mgr']));
for ($i = 0; $i < 5; ++$i) {
    check(!$factors->consume(1, 'bad'), 'invalid code');
}
$next = $otp->oathTotp($secret, $now + 1);
check(!$factors->consume(1, $next), 'locked');
$db->table('manager_totp')->update(['blocked_until' => time() - 1]);
check($factors->consume(1, $next), 'unlocked');
check(!$factors->consume(1, $next), 'replay');
$new = $otp->generateSecretKey();
check($factors->enroll(1, $new, $otp->getCurrentOtp($new), true), 'rotation');
$db->table('manager_totp')->update(['user_id' => 2]);
try {
    $factors->consume(2, $current);
    throw new LogicException('Accepted transplanted ciphertext');
} catch (RuntimeException $e) {
    check($e->getMessage() === 'Invalid encrypted factor', 'account binding');
}
echo "Manager 2FA tests passed\n";
