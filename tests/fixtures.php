<?php

// Keep the real UserManager process() and stop at the first instruction
// of its successful authProcess(), before touching an actual PHP session.
namespace EvolutionCMS\Exceptions {
    class ServiceActionException extends \Exception {}
}

namespace EvolutionCMS\Models {
    class User extends \Illuminate\Database\Eloquent\Model
    {
        public $username = 'test';
        public $password = 'placeholder';
        public $settings;
        public $attributes;

        public static function query()
        {
            $user = new self();
            $user->settings = collect();
            $user->attributes = new class {
                public $failedlogincount = 0, $blockeduntil = 0, $blockedafter = 0, $blocked = 0, $verified = 1;
                public function save() {}
            };
            return $user;
        }

        public function getKey() { return 1; }
        public function where(...$args) { return $this; }
        public function first() { return $this; }
    }
}

namespace {
    class SessionBoundary extends Exception {}
    class TestApp extends Illuminate\Container\Container
    {
        public bool $backend = true;
        public function isBackend() { return $this->backend; }
        public function getContext() { return $this->backend ? 'mgr' : 'web'; }
        public function getConfig($key) { return 5; }
        public function getManagerApi() { return $this; }
        public function getHashType($password) { return 'phpass'; }
        public function invokeEvent(...$args) { return false; }
        public function cleanupExpiredLocks() { throw new SessionBoundary(); }
    }
    function evo() { static $app = new TestApp(); return $app; }
    function EvolutionCMS() { return evo(); }
    function login($username, $password) { return $password === 'test-password'; }
    class Lang {
        public static function get($key) { return $key; }
    }
    class Validator {
        public static function make(...$args) { return new self(); }
        public function errors() { return collect(); }
        public function fails() { return false; }
    }
}
