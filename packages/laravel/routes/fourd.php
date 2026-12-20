<?php

use Illuminate\Support\Facades\Route;
use Vaqnova\FourDAuth\Laravel\FourDController;

Route::post('{action}', FourDController::class)
    ->where('action', 'register-options|register-verify|pay-challenge|pay-approve')
    ->name('fourd.action');
