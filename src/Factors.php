<?php

declare(strict_types=1);

namespace Zif91\Evo2fa;

use Illuminate\Database\Connection;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Database\UniqueConstraintViolationException;
use PragmaRX\Google2FA\Google2FA;
use RuntimeException;

final class Factors
{
    private const TABLE = 'manager_totp';
    private readonly string $key;

    public function __construct(
        private readonly Connection $db,
        #[\SensitiveParameter] string $encodedKey,
        private readonly Google2FA $otp = new Google2FA(),
    ) {
        $key = base64_decode($encodedKey, true);
        if ($key === false || strlen($key) !== SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_KEYBYTES) {
            throw new RuntimeException('Invalid or missing EVO_2FA_KEY');
        }
        $this->key = $key;
    }

    public function install(): void
    {
        $schema = $this->db->getSchemaBuilder();
        if (!$schema->hasTable(self::TABLE)) {
            $schema->create(self::TABLE, static function (Blueprint $table) {
                $table->unsignedBigInteger('user_id')->primary();
                $table->text('secret');
                $table->unsignedBigInteger('last_step');
                $table->unsignedInteger('failures')->default(0);
                $table->unsignedBigInteger('blocked_until')->default(0);
            });
        }
    }

    public function enroll(int $id, #[\SensitiveParameter] string $secret, #[\SensitiveParameter] string $code, bool $replace): bool
    {
        $step = $this->match($secret, $code, 0);
        if ($step === null) {
            return false;
        }

        $nonce = random_bytes(SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES);
        $cipher = sodium_crypto_aead_xchacha20poly1305_ietf_encrypt($secret, (string) $id, $nonce, $this->key);
        $values = [
            'secret' => base64_encode($nonce.$cipher),
            'last_step' => $step,
            'failures' => 0,
            'blocked_until' => 0,
        ];
        $table = $this->db->table(self::TABLE);
        if ($replace) {
            return $table->where('user_id', $id)->update($values) === 1;
        }
        try {
            return $table->insert(['user_id' => $id] + $values);
        } catch (UniqueConstraintViolationException) {
            return false;
        }
    }

    public function consume(int $id, #[\SensitiveParameter] mixed $code): bool
    {
        return $this->db->transaction(function () use ($id, $code) {
            $query = $this->db->table(self::TABLE)->where('user_id', $id);
            $row = (clone $query)->lockForUpdate()->first();
            if (!$row || $row->blocked_until > time()) {
                return false;
            }

            $raw = base64_decode($row->secret, true);
            $n = SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES;
            $secret = sodium_crypto_aead_xchacha20poly1305_ietf_decrypt(
                substr($raw, $n), (string) $id, substr($raw, 0, $n), $this->key
            );
            if ($secret === false) {
                throw new RuntimeException('Invalid encrypted factor');
            }

            $step = $this->match($secret, $code, (int) $row->last_step);
            if ($step === null) {
                $count = (int) $row->failures + 1;
                $query->update([
                    'failures' => $count >= 5 ? 0 : $count,
                    'blocked_until' => $count >= 5 ? time() + 900 : 0,
                ]);
                return false;
            }

            return $query->where('last_step', '<', $step)->update([
                'last_step' => $step,
                'failures' => 0,
                'blocked_until' => 0,
            ]) === 1;
        });
    }

    private function match(#[\SensitiveParameter] string $secret, #[\SensitiveParameter] mixed $code, int $last): ?int
    {
        if (!is_string($code) || !preg_match('/\A[0-9]{6}\z/', $code)) {
            return null;
        }

        $now = $this->otp->getTimestamp();
        foreach ([$now, $now - 1, $now + 1] as $step) {
            if ($step > $last && hash_equals($this->otp->oathTotp($secret, $step), $code)) {
                return $step;
            }
        }
        return null;
    }
}
