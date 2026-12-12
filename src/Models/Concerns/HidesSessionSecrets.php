<?php

declare(strict_types=1);

namespace Harryes\SentinelLog\Models\Concerns;

/**
 * Keeps session secrets out of a model's array and JSON forms.
 *
 * A raw session ID, together with the app key, is enough to forge that
 * user's session cookie. The device token is what a session is bound to for
 * hijacking detection. A "your recent logins" page that returns these models
 * as JSON, or a log line that dumps one, would otherwise hand both to any
 * script running in the page. They stay readable as attributes
 * ($log->session_id) for code that needs them; call makeVisible('session_id')
 * to serialize the ID on purpose.
 */
trait HidesSessionSecrets
{
    public function initializeHidesSessionSecrets(): void
    {
        $this->makeHidden('session_id');
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        $data = parent::toArray();

        if (isset($data['device_info']) && is_array($data['device_info'])) {
            unset($data['device_info']['token']);
        }

        return $data;
    }
}
