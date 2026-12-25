<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * An account marked read-only (core's user-config-readonly) must not write through
 * os-sso's API. Core only checks that where a model is saved by its own base class, so
 * every other write has to call throwReadOnly() -- and one that forgot let an auditor
 * link root to an identity of their own. Checked on the source, so that an action added
 * tomorrow is covered without anyone remembering this file.
 */

T::group('Read-only accounts: every write in the API asks');

$dir = dirname(__DIR__, 2) . '/src/opnsense/mvc/app/controllers/OPNsense/SSO/Api';
// Core's own save path, which refuses a read-only account itself.
$coreWrites = '/\$this->(addBase|setBase|delBase|toggleBase)\(/';
// Gives up the caller's own elevated groups, nothing else.
$allowed = ['ElevationController::dropAction'];

$checked = 0;
foreach (glob($dir . '/*Controller.php') as $file) {
    $source = file_get_contents($file);
    if (str_contains($source, 'function doAuth(')) {
        continue; // no WebGUI account behind these: the login endpoints, SCIM, the exchange
    }
    $class = basename($file, '.php');
    preg_match_all('/(\/\*\*(?:(?!\*\/).)*\*\/)\s+(?:public|private|protected) function (\w+)\([^)]*\)[^{]*\{(.*?)\n    \}/s', $source, $m, PREG_SET_ORDER);
    preg_match_all('/function (\w+)\([^)]*\)[^{]*\{(.*?)\n    \}/s', $source, $all, PREG_SET_ORDER);
    $bodies = array_column($all, 2, 1);
    foreach ($m as [, $doc, $name, $body]) {
        if (!str_ends_with($name, 'Action') || !preg_match('/^\s*(\/\*\*|\*)\s*POST /m', $doc)) {
            continue;
        }
        $checked++;
        // The action itself, and the helpers of the class it goes through.
        $reached = $body;
        preg_match_all('/\$this->(\w+)\(/', $body, $calls);
        foreach ($calls[1] as $helper) {
            $reached .= $bodies[$helper] ?? '';
        }
        $id = $class . '::' . $name;
        truthy(
            in_array($id, $allowed, true) || str_contains($reached, '$this->throwReadOnly()') || preg_match($coreWrites, $reached),
            $id . ' refuses a read-only account'
        );
    }
    // An action that insists on POST but does not say so above would slip past.
    foreach ($bodies as $name => $body) {
        if (str_ends_with($name, 'Action') && str_contains($body, 'isPost()')) {
            truthy(preg_match('/POST [^\n]*\s(?:[^\/]|\/(?!\*))*?function ' . $name . '\(/s', $source), $class . '::' . $name . ' is documented as a POST');
        }
    }
}
truthy($checked >= 13, "the actions were found ($checked)");
