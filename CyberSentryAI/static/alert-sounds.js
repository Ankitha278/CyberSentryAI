(() => {
    "use strict";

    const page = document.getElementById("alerts-page");
    if (!page) {
        const dashboard = document.getElementById("dashboard-alert-counts");
        if (dashboard) startDashboardPolling(dashboard);
        return;
    }

    function startDashboardPolling(root) {
        let lastSeenId = Number(root.dataset.initialAlertId) || 0;
        let timer = null;
        let controller = null;
        let stopped = false;
        let inProgress = false;
        let unloading = false;

        async function refreshCounts() {
            if (inProgress || stopped) return;
            inProgress = true;
            controller = new AbortController();
            try {
                const response = await fetch(
                    `${root.dataset.pollUrl}?after_id=${encodeURIComponent(lastSeenId)}`,
                    {
                        credentials: "same-origin",
                        cache: "no-store",
                        headers: { Accept: "application/json" },
                        signal: controller.signal,
                    }
                );
                if (response.status === 401) {
                    stopped = true;
                    return;
                }
                if (!response.ok) {
                    throw new Error(`Alert count refresh returned HTTP ${response.status}.`);
                }
                const payload = await response.json();
                for (const alert of payload.alerts || []) {
                    const id = Number(alert.id);
                    if (Number.isSafeInteger(id) && id > lastSeenId) lastSeenId = id;
                }
                for (const [key, value] of Object.entries(payload.stats || {})) {
                    const counter = document.querySelector(`[data-alert-stat="${key}"]`);
                    if (counter && Number.isInteger(value)) counter.textContent = String(value);
                }
            } catch (error) {
                if (error.name !== "AbortError") {
                    console.warn("Could not refresh dashboard alert counts.", error);
                }
            } finally {
                inProgress = false;
                controller = null;
                if (!document.hidden && !stopped && !unloading) {
                    timer = window.setTimeout(refreshCounts, 7000);
                }
            }
        }

        document.addEventListener("visibilitychange", () => {
            if (document.hidden && timer) {
                window.clearTimeout(timer);
                timer = null;
            } else if (!document.hidden && !timer && !inProgress && !stopped) {
                timer = window.setTimeout(refreshCounts, 250);
            }
        });
        window.addEventListener("pagehide", () => {
            unloading = true;
            stopped = true;
            if (timer) window.clearTimeout(timer);
            if (controller) controller.abort();
        }, { once: true });

        timer = window.setTimeout(refreshCounts, 7000);
    }

    const elements = {
        enabled: document.getElementById("sound-enabled"),
        enableButton: document.getElementById("enable-audio"),
        testButton: document.getElementById("test-sound"),
        testSeverity: document.getElementById("test-severity"),
        silenceButton: document.getElementById("silence-sound"),
        volume: document.getElementById("sound-volume"),
        volumeValue: document.getElementById("volume-value"),
        indicator: document.getElementById("sound-indicator"),
        status: document.getElementById("sound-status"),
        liveAlerts: document.getElementById("live-alerts"),
    };

    const preferenceKey = "cybersentry-alert-sound-preferences";
    const pollIntervalMs = 7000;
    const maximumLiveNotifications = 12;
    const maximumQueuedSounds = 3;
    const allowedSeverities = new Set(["Low", "Medium", "High", "Critical"]);
    let enabled = false;
    let volume = 35;
    let audioContext = null;
    let pollingTimer = null;
    let requestController = null;
    let pollInProgress = false;
    let pollingStopped = false;
    let pageUnloading = false;
    let lastSeenId = Number(page.dataset.initialAlertId) || 0;
    let playbackToken = 0;
    let playbackQueue = [];
    let playbackActive = false;
    const oscillators = new Set();
    const pendingDelays = new Map();

    function setStatus(message, isError = false) {
        elements.status.textContent = message;
        elements.status.classList.toggle("error", isError);
    }

    function updateControls() {
        elements.enabled.checked = enabled;
        elements.volume.value = String(volume);
        elements.volumeValue.value = `${volume}%`;
        const audioReady = audioContext && audioContext.state === "running";
        const soundAvailable = enabled && audioReady;
        elements.indicator.textContent = soundAvailable
            ? "Unmuted"
            : enabled
                ? "Enabled · browser interaction needed"
                : "Muted";
        elements.indicator.classList.toggle("enabled", soundAvailable);
        elements.enableButton.textContent = soundAvailable
            ? "Alert Sounds Enabled"
            : "Enable Alert Sounds";
    }

    function persistPreferences() {
        try {
            localStorage.setItem(
                preferenceKey,
                JSON.stringify({ enabled, volume })
            );
            return true;
        } catch (error) {
            console.warn("Could not save alert sound preferences.", error);
            return false;
        }
    }

    function loadPreferences() {
        try {
            const stored = JSON.parse(localStorage.getItem(preferenceKey) || "{}");
            enabled = stored.enabled === true;
            if (Number.isInteger(stored.volume) && stored.volume >= 0 && stored.volume <= 100) {
                volume = stored.volume;
            }
        } catch (error) {
            enabled = false;
            volume = 35;
            console.warn("Could not read alert sound preferences.", error);
        }
        updateControls();
    }

    function createAudioContext() {
        const AudioContextConstructor =
            window.AudioContext || window.webkitAudioContext;
        if (!AudioContextConstructor) return null;
        if (!audioContext) audioContext = new AudioContextConstructor();
        return audioContext;
    }

    async function enableAudio() {
        enabled = true;
        if (!persistPreferences()) {
            setStatus("Sound is enabled for this page, but browser storage is unavailable; this preference may not persist after closing the page.", true);
        }

        try {
            const context = createAudioContext();
            if (!context) {
                enabled = false;
                persistPreferences();
                updateControls();
                setStatus("This browser does not support Web Audio. Visual alert notifications remain available.", true);
                return false;
            }
            await context.resume();
            updateControls();
            setStatus(
                "Alert sounds are enabled. You can mute at any time; Critical tones play only a short, limited sequence."
            );
            return true;
        } catch (error) {
            updateControls();
            setStatus("The browser has not enabled audio yet. Click Enable Alert Sounds again after interacting with the page; visual notifications will continue.", true);
            console.warn("Could not initialize alert audio.", error);
            return false;
        }
    }

    function playTone(frequency, durationMs, token) {
        if (!audioContext || audioContext.state !== "running" || token !== playbackToken) {
            return;
        }

        const oscillator = audioContext.createOscillator();
        const gain = audioContext.createGain();
        const now = audioContext.currentTime;
        const duration = durationMs / 1000;
        const peak = Math.max(0.0001, 0.14 * (volume / 100));

        oscillator.type = "sine";
        oscillator.frequency.setValueAtTime(frequency, now);
        gain.gain.setValueAtTime(0.0001, now);
        gain.gain.exponentialRampToValueAtTime(peak, now + 0.02);
        gain.gain.exponentialRampToValueAtTime(0.0001, now + duration);
        oscillator.connect(gain);
        gain.connect(audioContext.destination);
        oscillators.add(oscillator);
        oscillator.addEventListener("ended", () => {
            oscillators.delete(oscillator);
            oscillator.disconnect();
            gain.disconnect();
        }, { once: true });
        oscillator.start(now);
        oscillator.stop(now + duration + 0.01);
    }

    function waitFor(ms, token) {
        return new Promise((resolve) => {
            if (token !== playbackToken) {
                resolve();
                return;
            }
            const timer = window.setTimeout(() => {
                pendingDelays.delete(timer);
                resolve();
            }, ms);
            pendingDelays.set(timer, resolve);
        });
    }

    function tonesFor(severity) {
        switch (severity) {
            case "Medium":
                return [[660, 100], [790, 110]];
            case "High":
                return [[520, 190], [390, 240]];
            case "Critical":
                return [[620, 150], [470, 180], [620, 150]];
            default:
                return [[740, 100]];
        }
    }

    async function playSequence(severity, token) {
        const tones = tonesFor(severity);
        for (let index = 0; index < tones.length; index += 1) {
            if (token !== playbackToken || !enabled) return;
            const [frequency, duration] = tones[index];
            playTone(frequency, duration, token);
            await waitFor(duration + 70, token);
        }
    }

    async function drainPlaybackQueue() {
        if (playbackActive) return;
        playbackActive = true;
        while (playbackQueue.length && enabled) {
            const severity = playbackQueue.shift();
            const token = playbackToken;
            await playSequence(severity, token);
        }
        playbackActive = false;
    }

    function stopPlayback() {
        playbackToken += 1;
        playbackQueue = [];
        for (const [timer, resolve] of pendingDelays) {
            window.clearTimeout(timer);
            resolve();
        }
        pendingDelays.clear();
        for (const oscillator of oscillators) {
            try {
                oscillator.stop();
            } catch (error) {
                if (error.name !== "InvalidStateError") {
                    console.warn("Could not stop an alert tone.", error);
                }
            }
        }
        oscillators.clear();
    }

    function enqueueSound(alert) {
        const severity = alert.severity === "Moderate" ? "Medium" : alert.severity;
        if (!allowedSeverities.has(severity) || alert.status !== "Active") return;
        if (!enabled) return;
        if (!audioContext || audioContext.state !== "running") {
            setStatus("A new alert arrived, but browser audio needs a user click. Select Enable Alert Sounds to hear future alerts.");
            return;
        }
        if (playbackQueue.length >= maximumQueuedSounds) {
            setStatus("Several alerts arrived together. Visual notifications are shown; the sound queue was limited to avoid continuous tones.");
            return;
        }
        playbackQueue.push(severity);
        drainPlaybackQueue();
    }

    function createActionForm(alertId, label, status) {
        const form = document.createElement("form");
        form.method = "post";
        form.action = page.dataset.statusUrlTemplate.replace(/\/0\/status$/, `/${alertId}/status`);
        form.dataset.stopAlertSound = "true";

        const token = document.createElement("input");
        token.type = "hidden";
        token.name = "csrf_token";
        token.value = page.dataset.csrfToken;
        form.append(token);

        const statusInput = document.createElement("input");
        statusInput.type = "hidden";
        statusInput.name = "status";
        statusInput.value = status;
        form.append(statusInput);

        const button = document.createElement("button");
        button.type = "submit";
        button.textContent = label;
        form.append(button);
        return form;
    }

    function displayAlert(alert) {
        const severity = alert.severity === "Moderate" ? "Medium" : alert.severity;
        const card = document.createElement("section");
        card.className = `live-alert ${allowedSeverities.has(severity) ? severity.toLowerCase() : ""}`;
        card.setAttribute(severity === "Critical" ? "role" : "aria-label", severity === "Critical" ? "alert" : `${severity} alert notification`);
        card.dataset.alertId = String(alert.id);

        const title = document.createElement("p");
        title.className = "live-alert-title";
        title.textContent = `${severity} alert #${alert.id}: ${alert.alert_type}`;
        card.append(title);

        const description = document.createElement("p");
        description.className = "live-alert-copy";
        description.textContent = alert.description;
        card.append(description);

        const actions = document.createElement("div");
        actions.className = "live-alert-actions";
        if (alert.status === "Active") {
            actions.append(
                createActionForm(alert.id, "Acknowledge", "Acknowledged"),
                createActionForm(alert.id, "Resolve", "Resolved")
            );
        } else if (alert.status === "Acknowledged") {
            actions.append(createActionForm(alert.id, "Resolve", "Resolved"));
        }
        if (severity === "Critical") {
            const silenceButton = document.createElement("button");
            silenceButton.type = "button";
            silenceButton.textContent = "Silence sound";
            silenceButton.addEventListener("click", stopPlayback);
            actions.append(silenceButton);
        }
        if (actions.childElementCount) card.append(actions);

        elements.liveAlerts.prepend(card);
        while (elements.liveAlerts.childElementCount > maximumLiveNotifications) {
            elements.liveAlerts.lastElementChild.remove();
        }
    }

    function updateStats(stats) {
        for (const [key, value] of Object.entries(stats || {})) {
            const counter = document.querySelector(`[data-alert-stat="${key}"]`);
            if (counter && Number.isInteger(value)) counter.textContent = String(value);
        }
    }

    async function pollForAlerts() {
        if (pollInProgress) return;
        pollInProgress = true;
        requestController = new AbortController();
        try {
            const response = await fetch(
                `${page.dataset.pollUrl}?after_id=${encodeURIComponent(lastSeenId)}`,
                {
                    credentials: "same-origin",
                    cache: "no-store",
                    headers: { Accept: "application/json" },
                    signal: requestController.signal,
                }
            );
            if (response.status === 401) {
                pollingStopped = true;
                setStatus("Your login session has expired. Sign in again to continue receiving live alerts.", true);
                stopPlayback();
                return;
            }
            if (!response.ok) {
                throw new Error(`Alert polling returned HTTP ${response.status}.`);
            }

            const payload = await response.json();
            updateStats(payload.stats);
            for (const alert of payload.alerts || []) {
                const id = Number(alert.id);
                if (!Number.isSafeInteger(id) || id <= lastSeenId) continue;
                lastSeenId = id;
                displayAlert(alert);
                enqueueSound(alert);
            }
        } catch (error) {
            if (error.name !== "AbortError") {
                console.warn("Could not poll for new alerts.", error);
                setStatus("Live alert checking is temporarily unavailable. The page will retry automatically.", true);
            }
        } finally {
            pollInProgress = false;
            requestController = null;
            if (!document.hidden && !pageUnloading && !pollingStopped) {
                pollingTimer = window.setTimeout(pollForAlerts, pollIntervalMs);
            }
        }
    }

    elements.enabled.addEventListener("change", async () => {
        if (elements.enabled.checked) {
            await enableAudio();
            return;
        }
        enabled = false;
        stopPlayback();
        const saved = persistPreferences();
        updateControls();
        setStatus(
            saved
                ? "Alert sounds are muted. New alert notifications will continue to appear on this page."
                : "Alert sounds are muted for this page, but browser storage is unavailable so this preference may not persist.",
            !saved
        );
    });

    elements.enableButton.addEventListener("click", enableAudio);

    elements.testButton.addEventListener("click", async () => {
        const ready = await enableAudio();
        if (ready) {
            playbackQueue.push(
                allowedSeverities.has(elements.testSeverity.value)
                    ? elements.testSeverity.value
                    : "Low"
            );
            drainPlaybackQueue();
        }
    });

    elements.silenceButton.addEventListener("click", () => {
        stopPlayback();
        setStatus("Current alert tones stopped. New alerts can still sound while sounds are enabled.");
    });

    elements.volume.addEventListener("input", () => {
        volume = Number(elements.volume.value);
        updateControls();
        if (!persistPreferences()) {
            setStatus("Volume applies for this page, but browser storage is unavailable; the preference may not persist.", true);
        }
    });

    document.addEventListener("submit", (event) => {
        if (event.target.matches("[data-stop-alert-sound]")) stopPlayback();
    });

    document.addEventListener("visibilitychange", () => {
        if (document.hidden && pollingTimer) {
            window.clearTimeout(pollingTimer);
            pollingTimer = null;
        } else if (!document.hidden && !pollingTimer && !pollInProgress && !pollingStopped) {
            pollingTimer = window.setTimeout(pollForAlerts, 250);
        }
    });

    window.addEventListener("pagehide", () => {
        pageUnloading = true;
        if (pollingTimer) window.clearTimeout(pollingTimer);
        if (requestController) requestController.abort();
        stopPlayback();
        if (audioContext && audioContext.state !== "closed") {
            audioContext.close().catch((error) => {
                console.warn("Could not close the alert audio context.", error);
            });
        }
    }, { once: true });

    loadPreferences();
    if (enabled) {
        setStatus("Alert sounds are enabled in your saved preference. Click Enable Alert Sounds once on this page to permit browser audio; notifications remain visible meanwhile.");
    }
    pollingTimer = window.setTimeout(pollForAlerts, pollIntervalMs);
})();
