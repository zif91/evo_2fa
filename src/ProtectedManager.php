<?php

declare(strict_types=1);

namespace Zif91\Evo2fa;

use EvolutionCMS\Exceptions\ServiceActionException;
use EvolutionCMS\UserManager\Services\UserManager;

final class ProtectedManager extends UserManager
{
    public function login(array $userData, bool $events = true, bool $cache = true)
    {
        $login = new PasswordLogin($userData, $events, $cache);
        return $login->process();
    }

    public function loginById(array $userData, bool $events = true, bool $cache = true)
    {
        $this->requireWeb($userData);
        return parent::loginById($userData, $events, $cache);
    }

    public function hashLogin(array $userData, bool $events = true, bool $cache = true)
    {
        $this->requireWeb($userData);
        return parent::hashLogin($userData, $events, $cache);
    }

    public function tokenLogin(array $userData, bool $events = true, bool $cache = true)
    {
        $this->requireWeb($userData);
        return parent::tokenLogin($userData, $events, $cache);
    }

    private function requireWeb(array $data): void
    {
        if (evo()->isBackend() || evo()->getContext() !== 'web' || ($data['context'] ?? 'web') !== 'web') {
            throw new ServiceActionException('Для входа в менеджер нужны пароль и одноразовый код.');
        }
    }
}
