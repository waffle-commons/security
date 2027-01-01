<?php

declare(strict_types=1);

namespace WaffleTests\Commons\Security\Helper\Voter;

/**
 * Intentionally does NOT implement VoterInterface — what a misconfigured
 * container hands out for a voter id, to exercise the SecureContainer guard.
 */
final class NotAVoter {}
