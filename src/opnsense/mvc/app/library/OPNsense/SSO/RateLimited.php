<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 */

namespace OPNsense\SSO;

/**
 * A source over its limit. RateLimiter has said so in the log, once: whoever catches this
 * answers it without a line of its own, or the limit would not limit what gets written.
 */
final class RateLimited extends \RuntimeException
{
}
