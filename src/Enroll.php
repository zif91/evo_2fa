<?php

declare(strict_types=1);

namespace Zif91\Evo2fa;

use EvolutionCMS\Models\User;
use Illuminate\Console\Command;
use PragmaRX\Google2FA\Google2FA;

final class Enroll extends Command
{
    protected $signature = 'manager:2fa {id} {--replace : Replace an existing device}';
    protected $description = 'Enroll a manager TOTP authenticator in a trusted terminal';

    public function handle(Factors $factors): int
    {
        if (PHP_SAPI !== 'cli' || !stream_isatty(STDIN) || !stream_isatty(STDOUT)) {
            $this->error('Требуется интерактивный терминал.');
            return self::FAILURE;
        }

        $id = filter_var($this->argument('id'), FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
        if (!$id || !($user = User::query()->find($id))) {
            $this->error('Пользователь не найден.');
            return self::FAILURE;
        }

        $replace = (bool) $this->option('replace');
        $name = json_encode($user->username, JSON_UNESCAPED_UNICODE | JSON_HEX_TAG);
        if (!$this->confirm(($replace ? 'Заменить' : 'Добавить')." устройство для #$id $name?")) {
            return self::FAILURE;
        }

        $factors->install();
        $secret = (new Google2FA())->generateSecretKey();
        $this->line("Введите ключ в приложение (TOTP, SHA1, 6 цифр, 30 секунд)\n$secret");
        $code = $this->secret('Код из приложения', false);
        if (!$factors->enroll($id, $secret, (string) $code, $replace)) {
            $this->error('Проверьте код и режим замены. Привязка не изменена.');
            return self::FAILURE;
        }

        $this->info('Готово. Для входа дождитесь следующего кода.');
        return self::SUCCESS;
    }
}
