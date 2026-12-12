<?php

declare(strict_types=1);

namespace Zif91\Evo2fa;

use EvolutionCMS\Exceptions\ServiceActionException;
use EvolutionCMS\UserManager\Services\Users\UserLogin;
use Throwable;

final class PasswordLogin extends UserLogin
{
    // UserManager calls this after password and account checks, before writeSession().
    public function authProcess()
    {
        if (evo()->isBackend() || $this->context !== 'web') {
            $valid = false;
            try {
                $valid = $this->context === 'mgr' && evo()->make(Factors::class)->consume(
                    (int) $this->user->getKey(),
                    $this->userData['evo_otp'] ?? null
                );
            } catch (Throwable $error) {
                // Database errors can include bindings. Never log the exception message.
                error_log('Evo 2FA verification unavailable: '.$error::class);
            }
            if (!$valid) {
                throw new ServiceActionException('Вход не подтверждён. Проверьте код или обратитесь к администратору.');
            }
        }

        parent::authProcess();
    }
}
