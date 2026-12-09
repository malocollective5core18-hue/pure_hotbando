<template>
  <div class="space-y-6">
    <!-- Header -->
    <div class="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
      <div>
        <h2 class="text-lg font-bold text-white">Router Fleet Management</h2>
        <p class="text-sm" style="color: #6b7280">Onboard site routers with the zero-touch script, then manage them over WireGuard</p>
      </div>
      <div class="flex gap-2">
        <button @click="refreshAll()" class="btn btn-secondary btn-sm" :disabled="loading">
          <i class="fas fa-sync-alt" :class="{ 'animate-spin': loading }"></i> Refresh
        </button>
        <button @click="activeTab = 'sitesetup'" class="btn btn-primary btn-sm"><i class="fas fa-location-dot mr-1"></i> Add Site Router</button>
      </div>
    </div>

    <!-- Stats -->
    <div class="grid grid-cols-2 sm:grid-cols-2 lg:grid-cols-4 gap-4">
      <div class="stat-card">
        <div class="flex items-center justify-between">
          <div><p class="stat-label">Total Routers</p><p class="stat-value">{{ stats.total }}</p></div>
          <div class="stat-icon" style="background: rgba(59,130,246,0.1); color: #60a5fa"><i class="fas fa-router"></i></div>
        </div>
      </div>
      <div class="stat-card">
        <div class="flex items-center justify-between">
          <div><p class="stat-label">Online</p><p class="stat-value" style="color: #34d399">{{ stats.online }}</p></div>
          <div class="stat-icon" style="background: rgba(16,185,129,0.1); color: #34d399"><i class="fas fa-check-circle"></i></div>
        </div>
      </div>
      <div class="stat-card">
        <div class="flex items-center justify-between">
          <div><p class="stat-label">Pending Provisioning</p><p class="stat-value" style="color: #f59e0b">{{ stats.pending }}</p></div>
          <div class="stat-icon" style="background: rgba(245,158,11,0.1); color: #f59e0b"><i class="fas fa-hourglass-half"></i></div>
        </div>
      </div>
      <div class="stat-card">
        <div class="flex items-center justify-between">
          <div><p class="stat-label">WireGuard</p><p class="stat-value" style="color: #a78bfa">{{ stats.wireguard }}</p></div>
          <div class="stat-icon" style="background: rgba(139,92,246,0.1); color: #a78bfa"><i class="fas fa-shield-halved"></i></div>
        </div>
      </div>
    </div>

    <!-- Tabs -->
    <div class="section-card" style="padding: 4px">
      <div class="flex gap-1">
        <button v-for="t in tabs" :key="t.key" @click="activeTab = t.key"
          class="flex-1 px-4 py-2.5 rounded-xl text-sm font-medium transition-all"
          :style="activeTab === t.key ? 'background: linear-gradient(135deg, #FF7A30, #ea6a24); color: #fff' : 'background: transparent; color: #6b7280'">
          <i :class="t.icon" class="mr-1.5"></i>{{ t.label }}
        </button>
      </div>
    </div>

    <!-- ===================== DETECT TAB ===================== -->
    <template v-if="activeTab === 'detect'">
      <!-- Auto detect (primary) -->
      <div class="section-card">
        <div class="section-header">
          <h3 class="section-title"><i class="fas fa-bolt" style="color: #FF7A30"></i> Auto Detect & Configure</h3>
        </div>
        <div class="section-body space-y-3">
          <p class="text-xs" style="color: #6b7280">LAN Detect runs <b>on this cloud server</b>. It cannot see a router you plugged in at 192.168.88.1. For a new site router, use <b>Site Setup</b> and paste the script in WebFig.</p>
          <button @click="activeTab = 'sitesetup'" class="btn btn-primary btn-sm"><i class="fas fa-location-dot mr-1"></i> Go to Site Setup</button>
          <p class="text-xs" style="color: #6b7280">Use Auto-Detect only if this HotBando server is on the same LAN as the MikroTik (HQ install), or the router already has a WireGuard tunnel.</p>
          <div class="flex gap-2 flex-wrap">
            <button @click="autoDetect()" :disabled="autoDetecting || configRunning" class="btn btn-primary">
              <i class="fas mr-1" :class="autoDetecting ? 'fa-spinner fa-spin' : 'fa-radar'"></i>
              {{ autoDetecting ? 'Detecting...' : 'Auto-Detect Router' }}
            </button>
            <button v-if="detectResult?.isMikrotik && !detectResult?.inDatabase" @click="quickConfigure()" :disabled="configRunning" class="btn btn-secondary">
              <i class="fas mr-1" :class="configRunning ? 'fa-spinner fa-spin' : 'fa-wand-magic-sparkles'"></i>
              {{ configRunning ? 'Configuring...' : 'Auto-Configure Now' }}
            </button>
          </div>
          <div v-if="detectResult" class="p-4 rounded-xl space-y-2" :style="detectResult.isMikrotik ? 'background: rgba(16,185,129,0.1); border: 1px solid rgba(16,185,129,0.2)' : 'background: rgba(239,68,68,0.1); border: 1px solid rgba(239,68,68,0.2)'">
            <p v-if="detectResult.isMikrotik" class="text-sm font-medium" style="color: #34d399"><i class="fas fa-check-circle mr-1"></i> MikroTik Detected ({{ detectForm.ip }})</p>
            <p v-else class="text-sm font-medium" style="color: #f87171"><i class="fas fa-times-circle mr-1"></i> {{ detectResult.message || 'Not a MikroTik device' }}</p>
            <div v-if="detectResult.isMikrotik" class="grid grid-cols-2 gap-2 mt-2">
              <div class="text-xs"><span style="color: #6b7280">Identity:</span> <span class="text-white font-medium">{{ detectResult.identity }}</span></div>
              <div class="text-xs"><span style="color: #6b7280">Model:</span> <span class="text-white font-medium">{{ detectResult.model }}</span></div>
              <div class="text-xs"><span style="color: #6b7280">Firmware:</span> <span class="text-white font-medium">{{ detectResult.firmware }}</span></div>
              <div class="text-xs"><span style="color: #6b7280">In DB:</span> <span :class="detectResult.inDatabase ? 'text-yellow-400' : 'text-green-400'">{{ detectResult.inDatabase ? 'Yes' : 'No' }}</span></div>
            </div>
            <p v-if="detectResult.credentialsAuto" class="text-xs mt-2" style="color: #FF7A30">
              <i class="fas fa-key mr-1"></i> Default credentials detected automatically — no password needed
            </p>
            <button v-if="detectResult.useSiteSetup || (!detectResult.isMikrotik && detectResult.message)" @click="activeTab = 'sitesetup'" class="btn btn-primary btn-sm w-full mt-2">
              <i class="fas fa-location-dot mr-1"></i> Open Site Setup
            </button>
            <button v-if="detectResult.isMikrotik && !detectResult.inDatabase" @click="activeTab = 'configure'" class="btn btn-secondary btn-sm w-full mt-2">
              <i class="fas fa-sliders mr-1"></i> Custom Configure (name, location, SSID)
            </button>
          </div>
          <!-- Manual / advanced fallback -->
          <details class="p-3 rounded-xl" style="background: #0a0a0f; border: 1px solid var(--border)">
            <summary class="text-xs cursor-pointer" style="color: #6b7280">Manual connect (IP + credentials)</summary>
            <div class="grid grid-cols-2 gap-3 mt-3">
              <div><label class="input-label">Router IP *</label><input v-model="detectForm.ip" class="form-input" placeholder="192.168.88.1"></div>
              <div><label class="input-label">API Port</label><input v-model.number="detectForm.port" type="number" class="form-input" placeholder="8728"></div>
            </div>
            <div class="grid grid-cols-2 gap-3 mt-3">
              <div><label class="input-label">Username</label><input v-model="detectForm.user" class="form-input" placeholder="admin"></div>
              <div><label class="input-label">Password</label><input v-model="detectForm.password" type="password" class="form-input" placeholder="admin"></div>
            </div>
            <button @click="detectRouter()" :disabled="!detectForm.ip || detecting" class="btn btn-secondary w-full mt-3">
              <i class="fas mr-1" :class="detecting ? 'fa-spinner fa-spin' : 'fa-plug'"></i>
              {{ detecting ? 'Connecting...' : 'Detect This IP' }}
            </button>
          </details>
        </div>
      </div>
      <div class="grid grid-cols-1 lg:grid-cols-2 gap-4 mt-4">
        <!-- ARP scan -->
        <div class="section-card">
          <div class="section-header">
            <h3 class="section-title"><i class="fas fa-network-wired" style="color: #60a5fa"></i> Found Devices</h3>
            <button @click="scanNetwork()" :disabled="scanning" class="btn btn-secondary btn-sm">
              <i class="fas mr-1" :class="scanning ? 'fa-spinner fa-spin' : 'fa-radar'"></i> {{ scanning ? 'Scanning...' : 'Scan' }}
            </button>
          </div>
          <div class="section-body">
            <p class="text-xs mb-3" style="color: #6b7280">Scans ARP table and local network for MikroTik devices by MAC OUI and API port — plus the WireGuard tunnel network, so remote routers that phoned home appear here as if local.</p>
            <div v-if="scanResults.length" class="space-y-2 max-h-72 overflow-y-auto">
              <div v-for="d in scanResults" :key="d.ip"
                class="flex items-center justify-between p-3 rounded-xl" style="background: #0a0a0f; border: 1px solid var(--border)">
                <div class="flex items-center gap-3">
                  <div class="w-2.5 h-2.5 rounded-full" :class="d.isMikrotik ? 'bg-green-500' : 'bg-gray-500'"></div>
                  <div>
                    <p class="text-sm font-medium text-white">{{ d.identity || d.ip }}</p>
                    <p class="text-xs font-mono" style="color: #6b7280">{{ d.ip }} <span v-if="d.mac">({{ d.mac }})</span></p>
                  </div>
                </div>
                <div class="flex items-center gap-2">
                  <span v-if="d.model" class="text-xs px-2 py-0.5 rounded-full" style="background: rgba(59,130,246,0.1); color: #60a5fa">{{ d.model }}</span>
                  <span v-if="d.source === 'tunnel'" class="text-xs px-2 py-0.5 rounded-full" style="background: rgba(139,92,246,0.15); color: #a78bfa" title="Remote router reachable over WireGuard tunnel — as if local">TUNNEL</span>
                  <span v-if="d.inDatabase" class="text-xs px-2 py-0.5 rounded-full" style="background: rgba(245,158,11,0.1); color: #f59e0b">In DB</span>
                  <button v-if="d.isMikrotik && !d.inDatabase" @click="useDetected(d)" class="text-xs px-2 py-1 rounded-lg" style="background: rgba(255,122,48,0.1); color: #FF7A30">
                    <i class="fas fa-arrow-right mr-1"></i>Use
                  </button>
                  <button v-if="d.source === 'tunnel'" @click="checkDetected(d)" class="text-xs px-2 py-1 rounded-lg" style="background: rgba(139,92,246,0.1); color: #a78bfa" title="Run Detect on this tunnel IP">
                    <i class="fas fa-plug mr-1"></i>Detect
                  </button>
                </div>
              </div>
            </div>
            <div v-else-if="!scanning" class="text-center py-6" style="color: #6b7280">
              <i class="fas fa-satellite-dish text-2xl mb-2 block" style="color: #1e1e2a"></i>
              <p class="text-sm">Click "Scan" to discover MikroTik devices on the network</p>
            </div>
          </div>
        </div>
      </div>
    </template>

    <!-- ===================== CONFIGURE TAB ===================== -->
    <template v-if="activeTab === 'configure'">
      <div class="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div class="section-card">
          <div class="section-header">
            <h3 class="section-title"><i class="fas fa-cog" style="color: #FF7A30"></i> Router Configuration</h3>
          </div>
          <div class="section-body space-y-3">
            <p class="text-xs" style="color: #6b7280">Configure the router's basic settings. These will be applied during the WireGuard setup.</p>
            <div class="grid grid-cols-2 gap-3">
              <div><label class="input-label">Router Name *</label><input v-model="configForm.routerName" class="form-input" placeholder="Dar Office Router"></div>
              <div><label class="input-label">SSID</label><input v-model="configForm.ssid" class="form-input" placeholder="HotBando-Free-WiFi"></div>
            </div>
            <div>
              <label class="input-label">Location</label>
              <select v-model="configForm.locationId" class="form-input" @change="onLocationSelect()">
                <option :value="null">-- None --</option>
                <option v-for="loc in locations" :key="loc.id" :value="loc.id">{{ loc.name }} ({{ loc.city || 'no city' }})</option>
              </select>
            </div>
            <div class="grid grid-cols-2 gap-3">
              <div><label class="input-label">Latitude</label><input v-model.number="configForm.latitude" type="number" step="any" class="form-input" placeholder="-6.7924"></div>
              <div><label class="input-label">Longitude</label><input v-model.number="configForm.longitude" type="number" step="any" class="form-input" placeholder="39.2083"></div>
            </div>
            <div class="p-3 rounded-xl" style="background: rgba(255,122,48,0.05); border: 1px solid rgba(255,122,48,0.15)">
              <p class="text-xs font-medium mb-1" style="color: #FF7A30"><i class="fas fa-info-circle mr-1"></i> Connection Details</p>
              <div class="grid grid-cols-2 gap-2 mt-2">
                <div class="text-xs"><span style="color: #6b7280">IP:</span> <span class="text-white font-mono">{{ detectForm.ip || 'Not set' }}</span></div>
                <div class="text-xs"><span style="color: #6b7280">Port:</span> <span class="text-white font-mono">{{ detectForm.port }}</span></div>
                <div class="text-xs"><span style="color: #6b7280">User:</span> <span class="text-white font-mono">{{ detectForm.user }}</span></div>
                <div class="text-xs"><span style="color: #6b7280">Password:</span> <span class="text-white font-mono">{{ detectForm.password ? '****' : '(empty)' }}</span></div>
              </div>
            </div>
            <button @click="startWireGuardConfig()" :disabled="!detectForm.ip || configRunning" class="btn btn-primary w-full">
              <i class="fas mr-1" :class="configRunning ? 'fa-spinner fa-spin' : 'fa-shield-halved'"></i>
              {{ configRunning ? 'Configuring...' : 'Auto-Configure WireGuard' }}
            </button>
          </div>
        </div>
        <div class="section-card">
          <div class="section-header">
            <h3 class="section-title"><i class="fas fa-route" style="color: #a78bfa"></i> What Will Happen</h3>
          </div>
          <div class="section-body">
            <div class="space-y-3">
              <div v-for="(step, i) in configSteps" :key="i" class="flex items-start gap-3 p-3 rounded-xl" style="background: #0a0a0f; border: 1px solid var(--border)">
                <div class="w-6 h-6 rounded-full flex items-center justify-center flex-shrink-0 text-xs font-bold"
                  :style="configProgress && configProgress.step > i ? 'background: rgba(16,185,129,0.2); color: #34d399' : 'background: rgba(255,122,48,0.1); color: #FF7A30'">
                  <i v-if="configProgress && configProgress.step > i" class="fas fa-check"></i>
                  <span v-else>{{ i + 1 }}</span>
                </div>
                <div>
                  <p class="text-sm font-medium text-white">{{ step.title }}</p>
                  <p class="text-xs mt-0.5" style="color: #6b7280">{{ step.desc }}</p>
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>
    </template>

    <!-- ===================== SITE SETUP TAB ===================== -->
    <template v-if="activeTab === 'sitesetup'">
      <div class="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div class="lg:col-span-2 space-y-3">
          <div class="section-card">
            <div class="section-header"><h3 class="section-title"><i class="fas fa-satellite-dish" style="color: #FF7A30"></i> Start router enrollment</h3></div>
            <div class="section-body space-y-3">
              <p class="text-xs" style="color: #9ca3af">Enrollment is split into independent scripts. Each next step stays locked until the server verifies the prior step.</p>
              <p class="text-xs" style="color:#93c5fd">Keep this page open during enrollment. HotBando checks each step automatically every 5 seconds; no ChatGPT troubleshooting is needed.</p>
              <label class="block text-xs" style="color: #9ca3af">RouterBOARD serial number
                <input v-model.trim="enrollmentSerial" class="form-input mt-1 w-full" autocomplete="off" placeholder="Enter the serial printed on the router" :disabled="!!activeEnrollment" />
              </label>
              <div class="text-xs space-y-1" style="color:#6b7280">
                <p>To read the serial from the router, copy this command into RouterOS Terminal:</p>
                <code class="block rounded-lg p-2 overflow-x-auto" style="background:#111118;color:#9ca3af">{{ routerIdentityCommand }}</code>
                <button @click="copyEnrollmentScript(routerIdentityCommand, 'Router identity check')" class="btn btn-secondary btn-sm">Copy serial check</button>
              </div>
              <button @click="createEnrollment" :disabled="creatingEnrollment || !enrollmentSerial || !!activeEnrollment" class="btn btn-primary btn-sm">
                <i class="fas mr-1" :class="creatingEnrollment ? 'fa-spinner fa-spin' : 'fa-key'"></i> Create enrollment session
              </button>
              <button v-if="activeEnrollment" @click="closeActiveEnrollment" class="btn btn-secondary btn-sm ml-2">Close steps</button>
              <div v-if="activeEnrollment" class="text-xs" style="color: #9ca3af">
                Session {{ activeEnrollment.sessionId }} · router {{ activeEnrollment.serialNumber }} · expires {{ formatDate(activeEnrollment.expiresAt) }}
              </div>
            </div>
          </div>

          <div v-if="activeEnrollment" class="section-card">
            <div class="section-header">
              <h3 class="section-title">STEP 1 - Router preparation</h3>
              <span class="text-xs" :style="preparationVerified ? 'color:#34d399' : 'color:#fbbf24'">{{ preparationVerified ? 'SERVER VERIFIED' : preparationReported ? 'AWAITING SERVER VERIFICATION' : 'NOT VERIFIED' }}</span>
            </div>
            <div class="section-body space-y-2">
              <p class="text-xs" style="color:#9ca3af">Read-only check of the physical serial, identity, model, RouterOS version, DNS and verified HTTPS. It does not change WAN, LAN, firewall, DHCP, WireGuard or scheduler settings.</p>
              <p class="text-xs" style="color:#93c5fd">Requires RouterOS 7.19 or newer and working DNS/internet. Download the .rsc file and import it in WebFig when possible; the script is short and also supports one-step paste.</p>
              <pre class="p-3 rounded-xl text-[11px] font-mono overflow-x-auto max-h-64 overflow-y-auto" style="background:#111118;border:1px solid var(--border);color:#9ca3af">{{ preparationScript }}</pre>
              <div class="flex gap-2 flex-wrap">
                <button @click="copyEnrollmentScript(preparationScript, 'Step 1')" class="btn btn-secondary btn-sm">Copy Script</button>
                <button @click="downloadEnrollmentScript(preparationScript, 'hotbando-step-1-preparation.rsc')" class="btn btn-secondary btn-sm">Download .rsc</button>
                <button @click="markPreparationExecuted" class="btn btn-secondary btn-sm">Mark as Executed</button>
                <button @click="resumeEnrollmentChecks" class="btn btn-primary btn-sm">Check Verification</button>
              </div>
              <p v-if="preparationReported && !preparationVerified" class="text-xs" style="color:#fbbf24">Your click is only a report. The server unlocks Step 2 only after the router POST verifies.</p>
            </div>
          </div>

          <div v-if="preparationVerified" class="section-card">
            <div class="section-header">
              <h3 class="section-title">STEP 2 - Server registration</h3>
              <span class="text-xs" :style="registrationVerified ? 'color:#34d399' : 'color:#fbbf24'">{{ registrationVerified ? 'SERVER VERIFIED' : registrationReported ? 'CHECKING SERVER' : 'READY' }}</span>
            </div>
            <div class="section-body space-y-2">
              <p class="text-xs" style="color:#9ca3af">This independent script reads the physical serial again and sends the one-time credential only in a certificate-verified HTTPS POST body. It prints no credential and imports only the server's pending-only router script after receiving the ASCII success marker.</p>
              <pre class="p-3 rounded-xl text-[11px] font-mono overflow-x-auto max-h-64 overflow-y-auto" style="background:#111118;border:1px solid var(--border);color:#9ca3af">{{ registrationScript }}</pre>
              <div class="flex gap-2 flex-wrap">
                <button @click="copyEnrollmentScript(registrationScript, 'Step 2')" class="btn btn-secondary btn-sm">Copy Script</button>
                <button @click="downloadEnrollmentScript(registrationScript, 'hotbando-step-2-registration.rsc')" class="btn btn-secondary btn-sm">Download .rsc</button>
                <button @click="markRegistrationExecuted" class="btn btn-secondary btn-sm">Mark as Executed</button>
                <button @click="resumeEnrollmentChecks" class="btn btn-primary btn-sm">Verify Registration</button>
              </div>
              <p v-if="registrationError" class="text-xs" style="color:#f87171">{{ registrationError }}</p>
            </div>
          </div>

          <div v-if="preparationVerified && registrationScript" class="section-card">
            <div class="section-header"><h3 class="section-title">STEP 3 - Registration verification</h3><span class="text-xs" :style="registrationVerified ? 'color:#34d399' : 'color:#fbbf24'">{{ registrationVerified ? 'VERIFIED' : 'WAITING FOR SERVER' }}</span></div>
            <div class="section-body space-y-2">
              <p class="text-xs" style="color:#9ca3af">The server confirms the credential was consumed once, the serial matches, and the router row was committed pending. “Mark as Executed” does not count as verification.</p>
              <div class="text-xs text-white">{{ registrationVerified ? (enrollmentVerification?.router_name || enrollmentVerification?.router_id) : 'No committed registration found' }} · {{ enrollmentVerification?.serial_number || activeEnrollment?.serialNumber }} · {{ enrollmentVerification?.setup_status || activeEnrollment?.sessionId }}</div>
              <button v-if="!registrationVerified" @click="resumeEnrollmentChecks" class="btn btn-primary btn-sm">Check registration status</button>
            </div>
          </div>

          <div v-if="registrationVerified" class="section-card">
            <div class="section-header"><h3 class="section-title">STEP 4 - Owner approval and provisioning</h3><span class="text-xs" :style="ownerApproved ? 'color:#34d399' : 'color:#fbbf24'">{{ ownerApproved ? 'OWNER APPROVED' : 'OWNER APPROVAL REQUIRED' }}</span></div>
            <div class="section-body space-y-2 text-xs">
              <div>Router: <span class="text-white">{{ enrollmentVerification?.router_name || enrollmentVerification?.router_id }}</span></div>
              <div>Serial: <span class="text-white">{{ enrollmentVerification?.serial_number }}</span></div>
              <div>Registration: <span class="text-white">{{ enrollmentVerification?.registration_verified ? 'Verified' : 'Not verified' }}</span></div>
              <div>Owner approval: <span class="text-white">{{ enrollmentVerification?.setup_status === 'pending' ? 'Pending' : ['configuring', 'configured'].includes(enrollmentVerification?.setup_status) ? 'Approved' : 'Not verified' }}</span></div>
              <div>Provisioning: <span class="text-white">{{ enrollmentVerification?.setup_status === 'configuring' ? 'In progress' : enrollmentVerification?.setup_status === 'configured' ? 'Configured' : enrollmentVerification?.setup_status === 'failed' ? 'Failed' : enrollmentVerification?.setup_status || 'Not started' }}</span></div>
              <div>Last heartbeat: <span class="text-white">{{ formatDate(enrollmentVerification?.last_heartbeat_at) }}</span></div>
              <div>Last successful WireGuard handshake: <span class="text-white">{{ formatDate(enrolledRouter?.last_handshake) }}</span></div>
              <div>Operational connectivity: <span class="text-white">{{ enrolledRouter?.status === 'online' ? 'Verified by router API or live WireGuard handshake' : 'Not verified' }}</span></div>
              <p v-if="enrollmentAutoPollPaused" class="text-xs" style="color:#fbbf24">Automatic enrollment checks paused after 10 minutes. Select “Refresh state” to continue checking.</p>
              <div class="flex gap-2 flex-wrap mt-2">
                <button v-if="enrollmentVerification?.setup_status === 'pending'" @click="connectRouter(enrolledRouter || enrollmentVerification)" class="btn btn-primary btn-sm">Approve and provision</button>
                <button @click="recoverPendingScript" class="btn btn-secondary btn-sm">Download pending router script</button>
                <button @click="resumeEnrollmentChecks" class="btn btn-secondary btn-sm">Refresh state</button>
              </div>
            </div>
          </div>

          <div v-if="registrationVerified" class="section-card">
            <div class="section-header">
              <h3 class="section-title">Read-only router check</h3>
              <span class="text-xs" style="color:#93c5fd">NO SETTINGS CHANGED</span>
            </div>
            <div class="section-body space-y-2">
              <p class="text-xs" style="color:#9ca3af">Owner approval triggers the complete HotBando configuration automatically through the router poller. You do not need to import another configuration script. Use this optional diagnostic if a setup check fails; it reports WAN, WireGuard, Wi-Fi bridge, DHCP, HotSpot, DNS, RADIUS and scheduler state without changing settings or displaying credentials.</p>
              <button @click="loadPostRegistrationDiagnostics" :disabled="loadingDiagnosticScript" class="btn btn-secondary btn-sm">
                <i class="fas mr-1" :class="loadingDiagnosticScript ? 'fa-spinner fa-spin' : 'fa-stethoscope'"></i>
                {{ loadingDiagnosticScript ? 'Preparing check…' : diagnosticScript ? 'Refresh read-only check' : 'Generate read-only check script' }}
              </button>
              <template v-if="diagnosticScript">
                <pre class="p-3 rounded-xl text-[11px] font-mono overflow-x-auto max-h-64 overflow-y-auto" style="background:#111118;border:1px solid var(--border);color:#9ca3af">{{ diagnosticScript }}</pre>
                <div class="flex gap-2 flex-wrap">
                  <button @click="copyEnrollmentScript(diagnosticScript, 'Read-only check')" class="btn btn-secondary btn-sm">Copy check script</button>
                  <button @click="downloadEnrollmentScript(diagnosticScript, 'hotbando-read-only-router-check.rsc')" class="btn btn-secondary btn-sm">Download .rsc</button>
                </div>
                <p class="text-xs" style="color:#fbbf24">Run in the intended router’s Terminal. A PASS means the setting exists; verify actual captive access with a separate unauthenticated Wi-Fi device.</p>
              </template>
            </div>
          </div>
        </div>
        <div class="section-card">
          <div class="section-header"><h3 class="section-title"><i class="fas fa-box-open" style="color: #60a5fa"></i> Already configured</h3></div>
          <div class="section-body space-y-2">
            <p class="text-xs" style="color: #6b7280">If the router was configured here first, just plug WAN + power at site. The WireGuard tunnel comes up by itself.</p>
            <p class="text-xs" style="color: #6b7280">LAN Detect is only for a MikroTik sitting on the same network as this server (HQ), not for a shop/campus install.</p>
            <button @click="activeTab = 'detect'" class="btn btn-secondary btn-sm w-full"><i class="fas fa-crosshairs mr-1"></i> LAN Detect (HQ only)</button>
          </div>
        </div>
      </div>
      <div class="section-card mt-4">
        <div class="section-header">
          <h3 class="section-title"><i class="fas fa-hourglass-half" style="color: #f59e0b"></i> Automatic provisioning / retry ({{ pendingRouters.length }})</h3>
          <button @click="refreshAll()" class="btn btn-secondary btn-sm"><i class="fas fa-sync-alt mr-1"></i> Refresh</button>
        </div>
        <div class="section-body">
          <div v-if="pendingRouters.length" class="space-y-2">
            <div v-for="r in pendingRouters" :key="r.id" class="flex items-center justify-between p-3 rounded-xl" style="background: #0a0a0f; border: 1px solid var(--border)">
              <div>
                <p class="text-sm font-medium text-white">{{ r.router_name || r.router_id }}</p>
                <p class="text-xs font-mono" style="color: #6b7280">{{ r.router_id }} · WG {{ r.wireguard_ip || '—' }}</p>
              </div>
              <button @click="connectRouter(r)" class="btn btn-primary btn-sm"><i class="fas fa-plug mr-1"></i> Connect</button>
            </div>
          </div>
          <p v-else class="text-sm text-center py-4" style="color: #6b7280">No pending routers. A router appears here within a minute of the site paste.</p>
        </div>
      </div>
      <div class="section-card mt-4">
        <div class="section-header">
          <h3 class="section-title"><i class="fas fa-key" style="color: #60a5fa"></i> Enrollment sessions</h3>
          <button @click="loadProvisioningSessions" class="btn btn-secondary btn-sm">Refresh sessions</button>
        </div>
        <div class="section-body space-y-2">
          <div v-for="session in provisioningSessions" :key="session.session_id" class="flex flex-wrap items-center justify-between gap-2 p-3 rounded-xl" style="background: #0a0a0f; border: 1px solid var(--border)">
            <div class="text-xs">
              <div class="text-white font-mono">{{ session.target_serial_normalized }} · {{ session.state.toUpperCase() }}</div>
              <div style="color: #9ca3af">Created {{ formatDate(session.created_at) }} · expires {{ formatDate(session.expires_at) }}</div>
            </div>
            <div class="flex gap-2">
              <button @click="resumeEnrollment(session)" class="btn btn-secondary btn-sm">Open steps</button>
              <button v-if="session.state === 'issued'" @click="revokeProvisioningSession(session)" class="btn btn-secondary btn-sm">Revoke</button>
            </div>
          </div>
          <p v-if="!provisioningSessions.length" class="text-xs" style="color: #6b7280">No provisioning sessions have been created.</p>
        </div>
      </div>
    </template>

    <!-- ===================== FLEET TAB ===================== -->
    <template v-if="activeTab === 'fleet'">
      <div class="section-card">
        <div class="section-header">
          <h3 class="section-title"><i class="fas fa-network-wired" style="color: #FF7A30"></i> Router Fleet</h3>
          <div class="flex gap-2 flex-wrap">
            <div class="relative">
              <input v-model="search" placeholder="Search routers..." class="form-input" style="max-width: 220px; padding-left: 32px">
              <i class="fas fa-search absolute left-3 top-1/2 -translate-y-1/2 text-xs" style="color: #6b7280"></i>
            </div>
            <select v-model="statusFilter" class="form-input" style="max-width: 140px">
              <option value="">All Status</option>
              <option value="online">Online</option>
              <option value="pending">Pending Provisioning</option>
              <option value="offline">Offline</option>
              <option value="degraded">Degraded</option>
              <option value="unknown">Unknown</option>
            </select>
          </div>
        </div>
        <div v-if="filteredRouters.length" class="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4 mt-4">
          <div v-for="r in filteredRouters" :key="r.id"
            class="section-card p-5 hover:border-[#2a2a3a] transition-all hover:-translate-y-0.5 cursor-pointer group"
            @click="viewRouter(r)">
            <div class="flex items-center justify-between mb-3">
              <div class="flex items-center gap-2.5">
                <div class="relative" title="Internet path: recent authenticated heartbeat to HotBando">
                  <div class="w-3 h-3 rounded-full" :class="r.status === 'online' ? 'bg-green-500' : r.status === 'unknown' ? 'bg-gray-500' : 'bg-red-500'"></div>
                  <div v-if="r.status === 'online'" class="pulse-online absolute inset-0"></div>
                </div>
                <span class="font-semibold text-white group-hover:text-[#FF7A30] transition-colors">{{ r.router_name || r.router_id }}</span>
              </div>
              <div class="flex items-center gap-1">
                <span v-if="r.wireguard_configured || r.wireguard_ip" class="text-xs px-1.5 py-0.5 rounded-full" style="background: rgba(139,92,246,0.15); color: #a78bfa" title="WireGuard configured">
                  <i class="fas fa-shield-halved"></i>
                </span>
                <span v-if="r.setup_status === 'pending'" class="text-xs px-2 py-0.5 rounded-full" style="background: rgba(245,158,11,0.15); color: #f59e0b" title="Waiting for Connect approval">
                  PENDING
                </span>
                <span v-else-if="r.setup_status === 'configuring'" class="text-xs px-2 py-0.5 rounded-full" style="background: rgba(59,130,246,0.15); color: #60a5fa" title="Config pushed, router pulling">
                  CONNECTING
                </span>
                <span v-else class="text-xs px-2 py-0.5 rounded-full" :class="r.status === 'online' ? 'bg-green-500/10 text-green-400' : r.status === 'unknown' ? 'bg-gray-500/10 text-gray-400' : 'bg-red-500/10 text-red-400'" title="Online means the router recently reached HotBando over authenticated HTTPS">{{ (r.status || 'unknown').toUpperCase() }}</span>
              </div>
            </div>
            <div class="text-sm space-y-1.5 mb-3" style="color: #9ca3af">
              <p class="flex items-center gap-2"><i class="fas fa-fingerprint w-4 text-center" style="color: #4b5563"></i> <span class="font-mono text-xs">{{ r.router_id }}</span></p>
              <p class="flex items-center gap-2"><i class="fas fa-server w-4 text-center" style="color: #4b5563"></i> <span class="font-mono text-xs">{{ r.host }}:{{ r.port || 8728 }}</span></p>
              <p class="flex items-center gap-2"><i class="fas fa-wifi w-4 text-center" style="color: #4b5563"></i> {{ r.ssid || '---' }}</p>
              <p class="flex items-center gap-2"><i class="fas fa-map-marker-alt w-4 text-center" style="color: #4b5563"></i> {{ r.location_name || 'No location' }}</p>
            </div>
            <div class="grid grid-cols-2 gap-2 mb-3">
              <div class="p-2 rounded-lg" style="background: rgba(59,130,246,0.08)">
                <p class="text-xs" style="color: #6b7280">CPU <span v-if="r.apiReachable && hasMetric(r.cpu_load)" class="text-green-400">LIVE</span></p>
                <div class="flex items-center gap-2 mt-1">
                  <div class="flex-1 h-1.5 rounded-full" style="background: #1e1e2a">
                    <div class="h-full rounded-full transition-all duration-500" :style="{ width: r.apiReachable && hasMetric(r.cpu_load) ? r.cpu_load + '%' : '0%', background: (r.cpu_load || 0) > 80 ? '#f87171' : '#60a5fa' }"></div>
                  </div>
                  <span class="text-xs font-mono text-white">{{ r.apiReachable && hasMetric(r.cpu_load) ? `${r.cpu_load}%` : '—' }}</span>
                </div>
              </div>
              <div class="p-2 rounded-lg" style="background: rgba(139,92,246,0.08)">
                <p class="text-xs" style="color: #6b7280">Memory <span v-if="r.apiReachable && hasMetric(r.memory_usage)" class="text-green-400">LIVE</span></p>
                <div class="flex items-center gap-2 mt-1">
                  <div class="flex-1 h-1.5 rounded-full" style="background: #1e1e2a">
                    <div class="h-full rounded-full transition-all duration-500" :style="{ width: r.apiReachable && hasMetric(r.memory_usage) ? r.memory_usage + '%' : '0%', background: (r.memory_usage || 0) > 80 ? '#f87171' : '#a78bfa' }"></div>
                  </div>
                  <span class="text-xs font-mono text-white">{{ r.apiReachable && hasMetric(r.memory_usage) ? `${r.memory_usage}%` : '—' }}</span>
                </div>
              </div>
              <p v-if="!r.apiReachable" class="col-span-2 text-[11px] text-white/40">
                {{ r.telemetryStatus === 'checking' ? 'Checking live RouterOS metrics…' : r.wireGuardStatus === 'online' ? 'Live RouterOS metrics unavailable; retrying automatically.' : 'Live metrics require the WireGuard management tunnel.' }}
              </p>
              <p v-else-if="r.live_checked_at" class="col-span-2 text-[10px] text-white/35">Updated {{ formatDate(r.live_checked_at) }}</p>
            </div>
            <div class="flex items-center justify-between pt-3" style="border-top: 1px solid var(--border)">
              <div class="flex items-center gap-3">
                <span class="flex items-center gap-1 text-xs" :title="`${r.customer_count || 0} customer accounts; ${r.active_bundle_users || 0} with active bundles`">
                  <i class="fas fa-users" :class="r.customer_count > 0 ? 'text-green-400' : 'text-gray-600'"></i>
                  <span :class="r.customer_count > 0 ? 'text-green-400' : 'text-gray-600'">{{ r.customer_count || 0 }}</span>
                </span>
                <span v-if="r.wireguard_ip" class="text-xs font-mono" style="color: #6b7280">{{ r.wireguard_ip }}</span>
              </div>
              <div class="flex gap-1.5">
                <button v-if="r.setup_status === 'pending'" @click.stop="connectRouter(r)" class="px-2 py-1 rounded-lg text-xs font-medium" style="background: rgba(255,122,48,0.15); color: #FF7A30" title="Retry automatic provisioning now">
                  <i class="fas fa-rotate mr-1"></i>Retry provisioning
                </button>
                <button @click.stop="viewRouter(r)" class="p-1.5 rounded-lg transition-colors" style="color: #6b7280" title="View"><i class="fas fa-eye hover:text-[#FF7A30] text-xs"></i></button>
                <button @click.stop="editRouter(r)" class="p-1.5 rounded-lg transition-colors" style="color: #6b7280" title="Edit"><i class="fas fa-edit hover:text-[#FF7A30] text-xs"></i></button>
                <button @click.stop="deleteRouter(r)" class="p-1.5 rounded-lg transition-colors" style="color: #6b7280" title="Delete"><i class="fas fa-trash hover:text-red-400 text-xs"></i></button>
              </div>
            </div>
          </div>
        </div>
        <div v-else-if="!loading" class="text-center py-16">
          <div class="inline-flex items-center justify-center w-20 h-20 rounded-2xl mb-4" style="background: rgba(255,122,48,0.08)">
            <i class="fas fa-router text-4xl" style="color: #FF7A30; opacity: 0.6"></i>
          </div>
          <p class="text-white font-medium mb-1">No routers found</p>
          <p class="text-sm mb-4" style="color: #6b7280">{{ search || statusFilter ? 'No routers match filters' : 'Start by detecting your first MikroTik router' }}</p>
          <button v-if="!search && !statusFilter" @click="activeTab = 'sitesetup'" class="btn btn-primary btn-sm">
            <i class="fas fa-location-dot mr-1"></i> Site Setup
          </button>
        </div>
      </div>
    </template>

    <!-- ===================== WIREGUARD TAB ===================== -->
    <template v-if="activeTab === 'wireguard'">
      <div class="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div class="section-card">
          <div class="section-header">
            <h3 class="section-title"><i class="fas fa-shield-halved" style="color: #FF7A30"></i> WireGuard Server</h3>
            <span v-if="wgServer.hostAgentReachable === false" class="text-xs px-2 py-0.5 rounded-full bg-red-500/10 text-red-400">
              <i class="fas fa-link-slash mr-1"></i> Host unreachable
            </span>
            <span v-else-if="wgServer.running" class="text-xs px-2 py-0.5 rounded-full bg-green-500/10 text-green-400">
              <i class="fas fa-check-circle mr-1"></i> Running
            </span>
            <span v-else class="text-xs px-2 py-0.5 rounded-full bg-red-500/10 text-red-400">Not running</span>
          </div>
          <div class="section-body space-y-4">
            <div class="p-3 rounded-xl text-xs space-y-1" style="background: #0a0a0f; border: 1px solid var(--border)">
              <div class="flex justify-between"><span style="color: #6b7280">Host control</span><span class="font-mono" :class="wgServer.identityMatches === false ? 'text-red-400' : wgServer.hostAgentReachable === true ? 'text-green-400' : 'text-gray-400'">{{ wgServer.identityMatches === false ? 'Identity mismatch' : wgServer.hostAgentReachable === true ? 'Reachable' : wgServer.hostAgentReachable === false ? 'Unreachable or unconfigured' : 'Shared-host status' }}</span></div>
              <div v-if="wgServer.identityMatches === true" class="flex justify-between"><span style="color: #6b7280">Server key</span><span class="font-mono text-green-400">Verified</span></div>
              <div v-if="wgServer.applyBlocked" class="text-amber-400">Peer preservation check blocked a host change. Review host status before retrying.</div>
              <div v-if="wgServer.error" class="text-red-300 break-words">{{ wgServer.error }}</div>
              <div v-if="wgServer.peerStatusError" class="text-red-300 break-words">{{ wgServer.peerStatusError }}</div>
            </div>
            <div v-if="wgServer.running" class="p-4 rounded-xl space-y-2" style="background: #0a0a0f; border: 1px solid var(--border)">
              <div class="flex justify-between text-sm"><span style="color: #6b7280">Interface</span><span class="font-mono text-white">{{ wgServer.interface }}</span></div>
              <div class="flex justify-between text-sm"><span style="color: #6b7280">Listen Port</span><span class="font-mono text-white">{{ wgServer.listenPort }}</span></div>
              <div class="flex justify-between text-sm"><span style="color: #6b7280">Server IP</span><span class="font-mono text-white">{{ wgServer.serverIp }}</span></div>
              <div class="flex justify-between text-sm"><span style="color: #6b7280">Public Host</span><span class="font-mono text-white">{{ wgServer.serverPublicIp }}</span></div>
              <div class="flex justify-between text-sm"><span style="color: #6b7280">Network</span><span class="font-mono text-white">{{ wgServer.network }}</span></div>
              <div v-if="wgServer.activePeers != null" class="flex justify-between text-sm"><span style="color: #6b7280">Active peers</span><span class="font-mono text-white">{{ wgServer.activePeers }} / {{ wgServer.wgPeers ?? wgPeers.length }}</span></div>
            </div>
            <div v-else class="p-4 rounded-xl text-sm text-center" style="background: #0a0a0f; border: 1px solid var(--border); color: #6b7280">
              <i class="fas fa-info-circle mr-1"></i> The host has not confirmed a running WireGuard interface. Router configuration stays blocked until it is ready.
            </div>
            <button @click="applyServerConfig()" class="btn btn-secondary btn-sm w-full" :disabled="applyingServer">
              <i class="fas mr-1" :class="applyingServer ? 'fa-spinner fa-spin' : 'fa-rotate'"></i>
              {{ applyingServer ? 'Applying...' : 'Re-apply Server Config' }}
            </button>
          </div>
        </div>
        <div class="section-card">
          <div class="section-header">
            <h3 class="section-title"><i class="fas fa-network-wired" style="color: #34d399"></i> Connected Peers</h3>
            <span class="text-xs px-2 py-0.5 rounded-full" style="background: rgba(59,130,246,0.1); color: #60a5fa">{{ wgPeers.length }} peers</span>
          </div>
          <div class="section-body">
            <div v-if="wgPeers.length" class="space-y-2 max-h-72 overflow-y-auto">
              <div v-for="p in wgPeers" :key="p.routerId" class="flex items-center justify-between p-3 rounded-xl" style="background: #0a0a0f; border: 1px solid var(--border)">
                <div>
                  <p class="text-sm font-medium text-white">{{ p.name }}</p>
                  <p class="text-xs font-mono" style="color: #6b7280">{{ p.wgIp }}</p>
                </div>
                <div class="text-right">
                  <p class="text-xs" :class="p.status === 'online' ? 'text-green-400' : 'text-red-400'">{{ p.status === 'online' ? 'Connected' : 'Offline' }}</p>
                  <p class="text-xs" style="color: #6b7280">{{ p.lastSeen ? new Date(p.lastSeen).toLocaleDateString() : 'Never' }}</p>
                </div>
              </div>
            </div>
            <div v-else class="text-center py-8" style="color: #6b7280">
              <i class="fas fa-shield-halved text-2xl mb-2 block" style="color: #1e1e2a"></i>
              <p class="text-sm">No WireGuard peers configured yet</p>
              <p class="text-xs mt-1">Configure a router in the Detect tab to add a peer</p>
            </div>
          </div>
        </div>
      </div>
    </template>

    <!-- ===================== ROUTER DETAIL MODAL ===================== -->
    <div v-if="detailRouter" class="fixed inset-0 flex items-center justify-center z-50 p-4" style="background: rgba(0,0,0,0.7)" @click.self="closeDetail">
      <div class="section-card w-full max-w-3xl max-h-[90vh] overflow-y-auto">
        <div class="p-5 flex items-center justify-between" style="border-bottom: 1px solid var(--border)">
          <div class="flex items-center gap-3">
            <div class="w-3 h-3 rounded-full" :class="detailRouter.status === 'online' ? 'bg-green-500' : detailRouter.status === 'degraded' ? 'bg-yellow-500' : detailRouter.status === 'unknown' ? 'bg-gray-500' : 'bg-red-500'"></div>
            <div>
              <h3 class="text-lg font-bold text-white">{{ detailRouter.router_name || detailRouter.router_id }}</h3>
              <p class="text-xs" style="color: #6b7280">{{ detailRouter.router_id }} &middot; {{ detailRouter.host }}:{{ detailRouter.port || 8728 }}</p>
            </div>
          </div>
          <button @click="closeDetail" class="p-2 rounded-lg" style="color: #6b7280"><i class="fas fa-times text-lg hover:text-white"></i></button>
        </div>
        <div class="p-5 space-y-4">
          <p v-if="detailLoading" class="text-xs" style="color:#9ca3af">Checking RouterOS management API…</p>
          <div v-else-if="detailRouter.apiReachable === true" class="text-xs text-green-400" role="status">
            RouterOS management API is reachable<span v-if="detailRouter.live_checked_at"> · last successful check {{ formatDate(detailRouter.live_checked_at) }}</span>
          </div>
          <div v-else-if="detailError" class="text-xs text-amber-300" role="status">
            <span>RouterOS check failed: {{ detailRouter.apiCheckCategory || 'router unavailable' }} — {{ detailError }}</span>
            <span v-if="detailRouter.apiCheckErrorId" class="block mt-1 text-gray-400">Diagnostic ID: {{ detailRouter.apiCheckErrorId }}</span>
            <span v-if="detailRouter.live_checked_at" class="block mt-1 text-gray-400">Last successful check: {{ formatDate(detailRouter.live_checked_at) }}</span>
          </div>
          <p v-else-if="detailRouter.live_checked_at" class="text-xs" style="color:#9ca3af">Last successful RouterOS API check: {{ formatDate(detailRouter.live_checked_at) }}</p>
          <div class="grid grid-cols-2 md:grid-cols-5 gap-3">
            <div class="p-3 rounded-xl text-center" style="background: rgba(59,130,246,0.08)" :title="`${detailRouter.active_bundle_users || 0} with active bundles`">
              <p class="text-xl font-bold text-white">{{ detailRouter.customer_count ?? detailRouter.total_users ?? 0 }}</p><p class="text-xs" style="color: #6b7280">Customers</p>
              <p class="text-[10px]" style="color:#6b7280">{{ detailRouter.active_bundle_users || 0 }} active bundles</p>
            </div>
            <div class="p-3 rounded-xl text-center" style="background: rgba(34,197,94,0.08)">
              <p class="text-xl font-bold text-white">{{ detailRouter.apiReachable ? (detailRouter.active_users || 0) : '—' }}</p><p class="text-xs" style="color: #6b7280">Router sessions</p>
              <p v-if="!detailRouter.apiReachable" class="text-[10px]" style="color:#f59e0b">Router API unavailable</p>
            </div>
            <div class="p-3 rounded-xl text-center" style="background: rgba(16,185,129,0.08)">
              <p class="text-xl font-bold text-white">{{ detailRouter.apiReachable ? `${detailRouter.cpu_load || 0}%` : '—' }}</p><p class="text-xs" style="color: #6b7280">CPU</p>
            </div>
            <div class="p-3 rounded-xl text-center" style="background: rgba(139,92,246,0.08)">
              <p class="text-xl font-bold text-white">{{ detailRouter.apiReachable ? `${detailRouter.memory_usage || 0}%` : '—' }}</p><p class="text-xs" style="color: #6b7280">Memory</p>
            </div>
            <div class="p-3 rounded-xl text-center" style="background: rgba(245,158,11,0.08)">
              <p class="text-xl font-bold text-white">{{ detailRouter.wireguard_ip || '---' }}</p><p class="text-xs" style="color: #6b7280">WG IP</p>
            </div>
          </div>
          <div class="grid grid-cols-2 gap-3">
            <div v-for="(item, i) in detailInfoItems" :key="i" class="p-3 rounded-xl" style="background: #0a0a0f; border: 1px solid var(--border)">
              <p class="text-xs mb-1" style="color: #6b7280">{{ item.label }}</p>
              <p class="text-sm font-mono text-white">{{ item.value || '---' }}</p>
            </div>
          </div>
          <div v-if="rotationRouterId === detailRouter.router_id" class="rounded-xl p-3" style="background: #0a0a0f; border: 1px solid var(--border)">
            <p class="text-xs" style="color: #fbbf24">Credential refresh staged for {{ rotationRouterId }} until {{ formatDate(rotationExpiresAt) }}. The currently authenticated router poller will retrieve and verify the replacement automatically. Keep the router online; do not delete its existing schedulers.</p>
          </div>
          <div class="flex gap-2 pt-2">
            <button v-if="detailRouter.setup_status === 'pending'" @click="connectRouter(detailRouter); closeDetail()" class="btn btn-primary btn-sm"><i class="fas fa-rotate mr-1"></i> Retry Provisioning</button>
            <button v-if="detailRouter.router_id" @click="checkRouterStatus(detailRouter)" :disabled="detailLoading" class="btn btn-secondary btn-sm" :aria-busy="detailLoading">
              <i class="fas mr-1" :class="detailLoading ? 'fa-spinner fa-spin' : 'fa-circle-check'"></i>{{ detailLoading ? 'Checking…' : 'Check Router Status' }}
            </button>
            <button v-if="['pending', 'configuring', 'configured'].includes(detailRouter.setup_status)" @click="rotateRouterCredentials(detailRouter)" :disabled="rotatingCredentials" class="btn btn-secondary btn-sm"><i class="fas fa-key mr-1"></i>{{ rotatingCredentials ? 'Generating…' : 'Rotate router credentials' }}</button>
            <button @click="editRouter(detailRouter); closeDetail()" class="btn btn-secondary btn-sm"><i class="fas fa-edit mr-1"></i> Edit</button>
            <button @click="deleteRouter(detailRouter)" class="btn btn-secondary btn-sm" style="color: #f87171"><i class="fas fa-trash mr-1"></i> Delete</button>
          </div>
        </div>
      </div>
    </div>

    <!-- ===================== EDIT MODAL ===================== -->
    <div v-if="showForm" class="fixed inset-0 flex items-center justify-center z-50 p-4" style="background: rgba(0,0,0,0.6)" @click.self="showForm = false">
      <div class="section-card w-full max-w-lg p-6">
        <h3 class="text-lg font-bold text-white mb-5">{{ editing ? 'Edit Router' : 'Add New Router' }}</h3>
        <form @submit.prevent="saveRouter" class="space-y-3">
          <div class="grid grid-cols-2 gap-3">
            <div><label class="input-label">Router ID *</label><input v-model="form.router_id" required class="form-input" placeholder="RT-001"></div>
            <div><label class="input-label">Router Name *</label><input v-model="form.router_name" required class="form-input" placeholder="Dar Office"></div>
          </div>
          <div class="grid grid-cols-2 gap-3">
            <div><label class="input-label">Host / IP *</label><input v-model="form.host" required class="form-input" placeholder="10.7.0.10"></div>
            <div><label class="input-label">Port</label><input v-model.number="form.port" type="number" class="form-input" placeholder="8728"></div>
          </div>
          <div class="grid grid-cols-2 gap-3">
            <div><label class="input-label">Username *</label><input v-model="form.user" required class="form-input" placeholder="admin"></div>
            <div><label class="input-label">Password *</label><input v-model="form.password" type="password" class="form-input"></div>
          </div>
          <div class="grid grid-cols-2 gap-3">
            <div><label class="input-label">SSID</label><input v-model="form.ssid" class="form-input" placeholder="HotBando-WiFi"></div>
            <div><label class="input-label">Location</label>
              <select v-model="form.location_id" class="form-input">
                <option :value="null">-- None --</option>
                <option v-for="loc in locations" :key="loc.id" :value="loc.id">{{ loc.name }}</option>
              </select>
            </div>
          </div>
          <div class="flex justify-end gap-3 pt-3" style="border-top: 1px solid var(--border)">
            <button type="button" @click="showForm = false" class="btn btn-ghost">Cancel</button>
            <button type="submit" class="btn btn-primary" :disabled="saving"><i v-if="saving" class="fas fa-spinner fa-spin mr-1"></i>{{ editing ? 'Save Changes' : 'Add Router' }}</button>
          </div>
        </form>
      </div>
    </div>

    <!-- Toast -->
    <div v-if="toast" class="fixed bottom-6 right-6 z-50 px-4 py-3 rounded-xl shadow-2xl text-sm font-medium" :style="toast.type === 'success' ? 'background: rgba(16,185,129,0.9); color: #fff' : 'background: rgba(239,68,68,0.9); color: #fff'">{{ toast.message }}</div>

    <!-- Terminal Modal -->
    <TerminalModal
      :show="showTerminal"
      :title="terminalTitle"
      :running="terminalRunning"
      :success="terminalSuccess"
      :error="terminalError"
      :progress="terminalProgress"
      :lines="terminalLines"
      @close="showTerminal = false"
    />
  </div>
</template>
<script setup>
import { ref, computed, onMounted, onUnmounted } from 'vue'
import { adminGet, adminPost, adminPut, adminDelete } from '../../api/client'
import TerminalModal from '../../components/TerminalModal.vue'

const activeTab = ref('sitesetup')
const tabs = [
  { key: 'sitesetup', label: 'Site Setup', icon: 'fas fa-location-dot' },
  { key: 'fleet', label: 'Fleet', icon: 'fas fa-network-wired' },
  { key: 'detect', label: 'LAN Detect', icon: 'fas fa-crosshairs' },
  { key: 'configure', label: 'Configure', icon: 'fas fa-cog' },
  { key: 'wireguard', label: 'WireGuard', icon: 'fas fa-shield-halved' }
]

const loading = ref(false)
const routers = ref([])
const successfulRouterStatusChecks = new Map()
const locations = ref([])
const search = ref('')
const statusFilter = ref('')
const toast = ref(null)
let liveRefreshTimer = null
let enrollmentExpiryTimer = null
let enrollmentPollingTimer = null
let enrollmentPollingStartedAt = 0
let routerStatusRequestId = 0
let telemetryRefreshRunning = false
const routerTelemetryAttemptedAt = new Map()
const currentTime = ref(Date.now())

// Detect
const detectForm = ref({ ip: '', port: 8728, user: 'admin', password: '' })
const detecting = ref(false)
const autoDetecting = ref(false)
const detectResult = ref(null)
const scanning = ref(false)
const scanResults = ref([])

// Configure
const configForm = ref({ routerName: '', ssid: 'HotBando-Free-WiFi', locationId: null, latitude: null, longitude: null })
const configRunning = ref(false)
const configProgress = ref(null)
const configSteps = [
  { title: 'Connect to MikroTik', desc: 'Establish API connection and identify the device' },
  { title: 'Check WireGuard support', desc: 'Verify WireGuard package and existing interfaces' },
  { title: 'Scan interfaces', desc: 'Enumerate available network interfaces' },
  { title: 'Generate WireGuard keys', desc: 'Create keypairs for server and router' },
  { title: 'Push config to router', desc: 'Create WG interface, peer, IP, routes, firewall' },
  { title: 'Register in database', desc: 'Save router details and WireGuard info' },
  { title: 'Update server peers', desc: 'Add router as peer on the HotBando server' },
  { title: 'Verify tunnel', desc: 'Test WireGuard connectivity' }
]

// Terminal
const showTerminal = ref(false)
const terminalTitle = ref('WireGuard Setup')
const terminalRunning = ref(false)
const terminalSuccess = ref(false)
const terminalError = ref(false)
const terminalProgress = ref(null)
const terminalLines = ref([])

// Fleet
const showForm = ref(false)
const editing = ref(null)
const saving = ref(false)
const form = ref({ router_id: '', router_name: '', host: '', port: 8728, user: 'admin', password: '', ssid: '', location_id: null })
const detailRouter = ref(null)
const detailLoading = ref(false)
const detailError = ref('')

// WireGuard
const wgServer = ref({})
const wgPeers = ref([])
const applyingServer = ref(false)

const stats = computed(() => ({
  total: routers.value.length,
  online: routers.value.filter(r => r.status === 'online').length,
  pending: routers.value.filter(r => r.setup_status === 'pending').length,
  wireguard: routers.value.filter(r => r.wireguard_configured || r.wireguard_ip).length,
  activeUsers: routers.value.reduce((sum, r) => sum + (r.active_users || 0), 0)
}))

const filteredRouters = computed(() => {
  return routers.value.filter(r => {
    const q = search.value.toLowerCase()
    const matchSearch = !q || (r.router_name || '').toLowerCase().includes(q) || (r.router_id || '').toLowerCase().includes(q) || (r.host || '').includes(q)
    const matchStatus = !statusFilter.value || (statusFilter.value === 'pending'
      ? r.setup_status === 'pending'
      : statusFilter.value === 'degraded'
        ? r.operationalState === 'degraded'
        : r.status === statusFilter.value)
    return matchSearch && matchStatus
  })
})

const detailInfoItems = computed(() => {
  if (!detailRouter.value) return []
  const r = detailRouter.value
  return [
    { label: 'Model', value: r.live_model || r.model },
    { label: 'Firmware', value: r.firmware_version },
    { label: 'Live RouterOS version', value: r.live_version },
    { label: 'Serial', value: r.serial_number },
    { label: 'SSID', value: r.ssid },
    { label: 'Location', value: r.location_name },
    { label: 'WireGuard IP', value: r.wireguard_ip },
    { label: 'WireGuard Configured', value: r.wireguard_configured ? 'Yes' : 'No' },
    { label: 'Internet path (authenticated heartbeat)', value: r.status || 'unknown' },
    { label: 'WireGuard tunnel', value: r.wireGuardStatus || 'unknown' },
    { label: 'Provisioning state', value: r.operationalState || 'unknown' },
    { label: 'Heartbeat', value: r.last_heartbeat_at ? formatDate(r.last_heartbeat_at) : 'Not observed' },
    { label: 'Last authenticated poll', value: r.last_poll_at ? formatDate(r.last_poll_at) : 'Not observed' },
    { label: 'Configuration verified', value: r.setup_completed_at ? formatDate(r.setup_completed_at) : 'Not verified' },
    { label: 'Management API check', value: r.live_checked_at || 'Not checked' }
  ]
})

function showToast(message, type = 'success') {
  toast.value = { message, type }
  setTimeout(() => { toast.value = null }, 3000)
}

function hasMetric(value) {
  return typeof value === 'number' && Number.isFinite(value)
}

onMounted(async () => {
  loading.value = true
  await Promise.all([loadRouters(), loadLocations(), loadWGStatus(), loadProvisioningSessions()])
  loading.value = false
  liveRefreshTimer = window.setInterval(() => loadRouters(), 15000)
  enrollmentExpiryTimer = window.setInterval(() => {
    currentTime.value = Date.now()
    if (rotationRouterId.value && rotationExpiresAt.value && new Date(rotationExpiresAt.value).getTime() <= currentTime.value) {
      rotationExpiresAt.value = null
      rotationRouterId.value = ''
      showToast('The staged router credential refresh expired; retry while the router is online.', 'error')
    }
  }, 1000)
})
onUnmounted(() => {
  window.clearInterval(liveRefreshTimer)
  window.clearInterval(enrollmentExpiryTimer)
  if (enrollmentPollingTimer) clearTimeout(enrollmentPollingTimer)
  preparationScript.value = ''
  registrationScript.value = ''
})

async function refreshAll() {
  loading.value = true
  await Promise.all([loadRouters(), loadLocations(), loadWGStatus(), loadProvisioningSessions()])
  loading.value = false
}

async function loadRouters() {
  try {
    const [routerResult, statusResult] = await Promise.allSettled([
      adminGet('/routers'), adminGet('/routers/status-all')
    ])
    if (routerResult.status !== 'fulfilled') throw routerResult.reason
    const sourceRouters = routerResult.value.routers || routerResult.value.data || []
    if (statusResult.status !== 'fulfilled') {
      routers.value = sourceRouters.map(router => ({ ...router, status: 'unknown', operationalState: 'unknown' }))
      showToast('Live router status is unavailable; displayed states are unknown.', 'error')
      return
    }
    const liveById = new Map((statusResult.value.routers || []).map(item => [String(item.routerId), item]))
    const previousById = new Map(routers.value.map(router => [String(router.router_id), router]))
    routers.value = sourceRouters.map(router => {
      const current = liveById.get(String(router.router_id))
      const previous = previousById.get(String(router.router_id))
      if (!current) return { ...router, status: 'unknown', operationalState: 'unknown' }
      return {
        ...router,
        status: current.internetStatus || 'unknown',
        operationalState: current.operationalState || 'unknown',
        wireGuardStatus: current.wireGuardStatus || 'unknown',
        // status-all is heartbeat/WireGuard evidence only; preserve the most
        // recent direct RouterOS result until the separate telemetry refresh.
        apiReachable: current.wireGuardStatus === 'online' && previous?.apiReachable === true,
        telemetryStatus: current.wireGuardStatus === 'online'
          ? (previous?.telemetryStatus || 'checking')
          : 'unavailable',
        total_users: Number(current.totalUsers ?? router.customer_count ?? 0),
        active_users: current.wireGuardStatus === 'online' && previous?.apiReachable === true
          ? previous.active_users
          : null,
        cpu_load: current.wireGuardStatus === 'online' && previous?.apiReachable === true ? previous.cpu_load : null,
        memory_usage: current.wireGuardStatus === 'online' && previous?.apiReachable === true ? previous.memory_usage : null,
        live_checked_at: current.wireGuardStatus === 'online'
          ? (previous?.live_checked_at || successfulRouterStatusChecks.get(router.router_id)?.lastChecked || router.live_checked_at || null)
          : null,
        last_handshake: current.lastHandshakeAt || null,
        last_heartbeat_at: current.lastHeartbeatAt || null,
        last_poll_at: current.lastPollAt || null,
        setup_completed_at: current.lastConfigurationVerifiedAt || null,
      }
    })
    void refreshRouterTelemetry()
  }
  catch (e) {
    console.error(e)
    routers.value = routers.value.map(router => ({ ...router, status: 'unknown', operationalState: 'unknown' }))
    showToast('Live router status could not be refreshed; displayed states are unknown.', 'error')
  }
}

async function refreshRouterTelemetry() {
  if (telemetryRefreshRunning) return
  telemetryRefreshRunning = true
  try {
    const now = Date.now()
    const candidates = routers.value.filter(router => router.wireGuardStatus === 'online' &&
      now - (routerTelemetryAttemptedAt.get(String(router.router_id)) || 0) >= 60000)
    for (const router of candidates) routerTelemetryAttemptedAt.set(String(router.router_id), now)
    const eligibleIds = new Set(candidates.map(router => String(router.router_id)))
    routers.value = routers.value.map(router => eligibleIds.has(String(router.router_id))
      ? { ...router, telemetryStatus: router.apiReachable ? router.telemetryStatus : 'checking' }
      : { ...router, apiReachable: false, telemetryStatus: 'unavailable', cpu_load: null, memory_usage: null })

    // Limit simultaneous RouterOS API sessions on both the host agent and
    // routers, while ensuring every reachable fleet peer receives a check.
    for (let offset = 0; offset < candidates.length; offset += 3) {
      await Promise.all(candidates.slice(offset, offset + 3).map(async router => {
        const routerID = router.router_id
        try {
          const response = await adminGet(`/routers/${encodeURIComponent(routerID)}/status`)
          if (!response?.success || response.status?.managementReachable !== true) throw new Error('RouterOS telemetry unavailable')
          const live = response.status
          const checkedAt = live.lastChecked || new Date().toISOString()
          successfulRouterStatusChecks.set(routerID, { lastChecked: checkedAt })
          const index = routers.value.findIndex(item => item.router_id === routerID)
          if (index >= 0) routers.value[index] = {
            ...routers.value[index], apiReachable: true, telemetryStatus: 'available',
            cpu_load: typeof live.cpu === 'number' && Number.isFinite(live.cpu) ? live.cpu : null,
            memory_usage: typeof live.memory === 'number' && Number.isFinite(live.memory) ? live.memory : null,
            active_users: typeof live.activeUsers === 'number' && Number.isFinite(live.activeUsers) ? live.activeUsers : null,
            live_checked_at: checkedAt
          }
        } catch (_) {
          const index = routers.value.findIndex(item => item.router_id === routerID)
          if (index >= 0) routers.value[index] = {
            ...routers.value[index], apiReachable: false, telemetryStatus: 'unavailable',
            cpu_load: null, memory_usage: null
          }
        }
      }))
    }
  } finally {
    telemetryRefreshRunning = false
  }
}

async function loadLocations() {
  try { const r = await adminGet('/locations'); locations.value = r.locations || r.data || [] }
  catch (e) { console.error(e) }
}

async function loadWGStatus() {
  try {
    const r = await adminGet('/mikrotik-setup/server-status')
    wgServer.value = r.server || {}
    wgPeers.value = r.peers || []
  } catch (e) { console.error(e) }
}

// ── Detect ──
async function detectRouter() {
  detecting.value = true
  detectResult.value = null
  try {
    const params = new URLSearchParams({
      ip: detectForm.value.ip,
      port: detectForm.value.port,
      user: detectForm.value.user,
      password: detectForm.value.password
    })
    const r = await adminGet('/mikrotik-setup/detect?' + params.toString())
    detectResult.value = r
    if (r.isMikrotik && !r.inDatabase) {
      configForm.value.routerName = r.identity || ''
    }
    if (r.credentialsAuto) {
      detectForm.value.user = r.credentialsAuto.user
      detectForm.value.password = r.credentialsAuto.password
      showToast('Default MikroTik credentials detected automatically — ready to configure', 'success')
    }
  } catch (e) {
    detectResult.value = { isMikrotik: false, message: e.response?.data?.message || e.message || 'Connection failed' }
  }
  detecting.value = false
}

async function scanNetwork() {
  scanning.value = true
  scanResults.value = []
  try {
    const r = await adminGet('/mikrotik-setup/scan')
    scanResults.value = r.devices || []
  } catch (e) {
    showToast('Scan failed: ' + (e.message || 'Unknown error'), 'error')
  }
  scanning.value = false
}

async function useDetected(d) {
  detectForm.value.ip = d.ip
  detectForm.value.port = d.port || 8728
  activeTab.value = 'configure'
  await detectRouter()
}

// ── One-button auto detect: scan → pick first new MikroTik → detect it ──
async function autoDetect() {
  autoDetecting.value = true
  detectResult.value = null
  try {
    await scanNetwork()
    const fresh = scanResults.value.filter(d => d.isMikrotik && !d.inDatabase)
    if (!fresh.length) {
      const registered = scanResults.value.filter(d => d.inDatabase)
      if (!scanResults.value.length) {
        detectResult.value = {
          isMikrotik: false,
          useSiteSetup: true,
          message: 'No router is visible to this cloud server. A factory MikroTik at 192.168.88.1 cannot be Auto-Detected from here. Open Site Setup and paste the site script in WebFig.'
        }
      } else {
        detectResult.value = {
          isMikrotik: false,
          useSiteSetup: true,
          message: `Auto-Detect only found ${registered.length} router(s) already in HotBando — not the one you just plugged in. Those are existing fleet devices. For a new router at 192.168.88.1, use Site Setup (paste the script), not Detect.`
        }
      }
      return
    }
    const d = fresh[0]
    detectForm.value.ip = d.ip
    detectForm.value.port = d.port || 8728
    detectForm.value.user = 'admin'
    detectForm.value.password = ''
    await detectRouter()
    if (detectResult.value?.isMikrotik && !detectResult.value?.inDatabase) {
      showToast('Router detected — press Auto-Configure Now', 'success')
    }
  } finally {
    autoDetecting.value = false
  }
}

// ── One-button auto configure with sensible defaults ──
async function quickConfigure() {
  configForm.value.routerName = detectResult.value?.identity || ('Router-' + detectForm.value.ip.replace(/\./g, '-'))
  configForm.value.ssid = 'HotBando-Free-WiFi'
  configForm.value.locationId = null
  configForm.value.latitude = null
  configForm.value.longitude = null
  startWireGuardConfig()
}

// ── Detect a tunnel (remote) device as if it were local ──
async function checkDetected(d) {
  detectForm.value.ip = d.ip
  detectForm.value.port = d.port || 8728
  await detectRouter()
}

// ── WireGuard Configure (SSE) ──
function startConfigure() {
  configForm.value.routerName = detectResult.value?.identity || ''
  activeTab.value = 'configure'
}

function onLocationSelect() {
  const loc = locations.value.find(l => l.id === configForm.value.locationId)
  if (loc && loc.latitude && loc.longitude) {
    configForm.value.latitude = loc.latitude
    configForm.value.longitude = loc.longitude
  }
}

function startWireGuardConfig() {
  if (!detectForm.value.ip) return showToast('Enter router IP first', 'error')

  terminalLines.value = []
  terminalRunning.value = true
  terminalSuccess.value = false
  terminalError.value = false
  terminalProgress.value = null
  terminalTitle.value = 'WireGuard Setup - ' + (detectForm.value.ip)
  showTerminal.value = true
  configRunning.value = true

  const token = document.cookie.match(/hotbando_session=([^;]+)/)?.[1] || ''

  fetch('/api/admin/mikrotik-setup/configure', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      ip: detectForm.value.ip,
      port: detectForm.value.port,
      user: detectForm.value.user,
      password: detectForm.value.password,
      routerName: configForm.value.routerName,
      ssid: configForm.value.ssid,
      locationId: configForm.value.locationId,
      latitude: configForm.value.latitude,
      longitude: configForm.value.longitude
    }),
    credentials: 'same-origin'
  }).then(response => {
    if (!response.ok) throw new Error('HTTP ' + response.status)
    const reader = response.body.getReader()
    const decoder = new TextDecoder()
    let buffer = ''

    function read() {
      reader.read().then(({ done, value }) => {
        if (done) {
          terminalRunning.value = false
          configRunning.value = false
          return
        }
        buffer += decoder.decode(value, { stream: true })
        const events = buffer.split('\n\n')
        buffer = events.pop()

        for (const evt of events) {
          const eventMatch = evt.match(/^event: (.+)$/m)
          const dataMatch = evt.match(/^data: (.+)$/m)
          if (!eventMatch || !dataMatch) continue

          const eventType = eventMatch[1]
          let data
          try { data = JSON.parse(dataMatch[1]) } catch { continue }

          if (eventType === 'log') {
            terminalLines.value.push({ message: data.message, type: data.type, time: data.time })
          } else if (eventType === 'progress') {
            terminalProgress.value = data
            configProgress.value = data
          } else if (eventType === 'detected') {
            terminalLines.value.push({ message: 'Detected: ' + data.identity + ' (' + data.model + ')', type: 'success' })
          } else if (eventType === 'keys-generated') {
            terminalLines.value.push({ message: 'Assigned WireGuard IP: ' + data.assignedIp, type: 'info' })
          } else if (eventType === 'done') {
            terminalSuccess.value = true
            terminalRunning.value = false
            configRunning.value = false
            if (data.router) {
              terminalLines.value.push({ message: 'Router ID: ' + data.router.routerID, type: 'success' })
            }
            loadRouters()
            loadWGStatus()
          } else if (eventType === 'error') {
            terminalLines.value.push({ message: data.message || 'Quick setup failed', type: 'error' })
            terminalError.value = true
            terminalRunning.value = false
            configRunning.value = false
          }
        }
        read()
      })
    }
    read()
  }).catch(err => {
    terminalLines.value.push({ message: 'Connection error: ' + err.message, type: 'error' })
    terminalError.value = true
    terminalRunning.value = false
    configRunning.value = false
  })
}

// ── Multi-step site enrollment ──
const enrollmentSerial = ref('')
const activeEnrollment = ref(null)
const preparationScript = ref('')
const registrationScript = ref('')
const diagnosticScript = ref('')
const loadingDiagnosticScript = ref(false)
const routerIdentityCommand = ':put ("serial=" . [/system routerboard get serial-number] . " model=" . [/system resource get board-name] . " routeros=" . [/system resource get version])'
const enrollmentAutoPollPaused = ref(false)
const preparationReported = ref(false)
const registrationReported = ref(false)
const enrollmentVerification = ref(null)
const registrationError = ref('')
const creatingEnrollment = ref(false)
const provisioningSessions = ref([])
const rotatingCredentials = ref(false)
const rotationRouterId = ref('')
const rotationExpiresAt = ref(null)
const pendingRouters = computed(() => routers.value.filter(r => r.setup_status === 'pending'))
const preparationVerified = computed(() => !!enrollmentVerification.value?.preparation_verified_at)
const registrationVerified = computed(() => enrollmentVerification.value?.registration_verified === true)
const ownerApproved = computed(() => ['configuring', 'configured'].includes(enrollmentVerification.value?.setup_status))
const enrolledRouter = computed(() => routers.value.find(r => String(r.router_id) === String(enrollmentVerification.value?.router_id)) || null)

function formatDate(value) { return value ? new Date(value).toLocaleString() : 'Not yet observed' }
function countdown(value) {
  if (!value) return 'unknown'
  const seconds = Math.max(0, Math.ceil((new Date(value).getTime() - currentTime.value) / 1000))
  return `${Math.floor(seconds / 60)}m ${seconds % 60}s`
}

async function loadProvisioningSessions() {
  try {
    const result = await adminGet('/router-provisioning/sessions')
    provisioningSessions.value = result.sessions || []
  } catch (e) { showToast('Unable to load provisioning sessions', 'error') }
}

async function createEnrollment() {
  if (creatingEnrollment.value || !enrollmentSerial.value) return
  creatingEnrollment.value = true
  activeEnrollment.value = null
  preparationScript.value = ''
  registrationScript.value = ''
  diagnosticScript.value = ''
  enrollmentVerification.value = null
  preparationReported.value = false
  registrationReported.value = false
  registrationError.value = ''
  try {
    const result = await adminPost('/router-provisioning/sessions', { serialNumber: enrollmentSerial.value })
    activeEnrollment.value = { ...result.session, state: 'issued' }
    preparationScript.value = result.preparationScript
    await loadProvisioningSessions()
    startEnrollmentPolling()
    showToast('Step 1 is ready. No router configuration has been changed.', 'success')
  } catch (e) {
    showToast(e.response?.data?.message || 'Failed to create enrollment session', 'error')
  } finally { creatingEnrollment.value = false }
}

async function resumeEnrollment(session) {
  activeEnrollment.value = {
    sessionId: session.session_id, serialNumber: session.target_serial_normalized,
    expiresAt: session.expires_at, state: session.state
  }
  enrollmentSerial.value = session.target_serial_normalized
  registrationScript.value = ''
  diagnosticScript.value = ''
  enrollmentVerification.value = null
  try {
    const step = await adminGet(`/router-provisioning/sessions/${encodeURIComponent(session.session_id)}/preparation-script`)
    preparationScript.value = step.script || ''
  } catch (e) { preparationScript.value = '' }
  await refreshEnrollmentVerification()
  startEnrollmentPolling()
}

async function refreshEnrollmentVerification({ refreshLists = true } = {}) {
  if (!activeEnrollment.value?.sessionId) return
  if (refreshLists) registrationError.value = ''
  try {
    const result = await adminGet(`/router-provisioning/sessions/${encodeURIComponent(activeEnrollment.value.sessionId)}/verification`)
    enrollmentVerification.value = result.verification
    if (result.verification?.preparation_verified_at && result.verification?.state === 'issued' && !registrationScript.value) {
      const step = await adminGet(`/router-provisioning/sessions/${encodeURIComponent(activeEnrollment.value.sessionId)}/registration-script`)
      registrationScript.value = step.script || ''
    }
    if (refreshLists && result.verification?.registration_verified) await loadRouters()
    if (refreshLists) await loadProvisioningSessions()
  } catch (e) {
    if (refreshLists) registrationError.value = e.response?.data?.message || 'The server could not verify this step yet.'
  }
}

function startEnrollmentPolling() {
  if (enrollmentPollingTimer) clearTimeout(enrollmentPollingTimer)
  enrollmentPollingStartedAt = Date.now()
  enrollmentAutoPollPaused.value = false
  const poll = async () => {
    if (!activeEnrollment.value?.sessionId) return
    await refreshEnrollmentVerification({ refreshLists: false })
    const verification = enrollmentVerification.value
    const terminal = ['expired', 'revoked', 'failed'].includes(verification?.state)
    const fullyOperational = verification?.setup_status === 'configured' && verification?.router_status === 'online'
    if (terminal || fullyOperational || !activeEnrollment.value?.sessionId) {
      enrollmentPollingTimer = null
      return
    }
    if (Date.now() - enrollmentPollingStartedAt >= 10 * 60 * 1000) {
      enrollmentPollingTimer = null
      enrollmentAutoPollPaused.value = true
      return
    }
    enrollmentPollingTimer = setTimeout(poll, 5000)
  }
  void poll()
}

async function loadPostRegistrationDiagnostics() {
  if (!activeEnrollment.value?.sessionId || loadingDiagnosticScript.value) return
  loadingDiagnosticScript.value = true
  try {
    const result = await adminGet(`/router-provisioning/sessions/${encodeURIComponent(activeEnrollment.value.sessionId)}/diagnostics-script`)
    diagnosticScript.value = result.script || ''
  } catch (e) {
    showToast(e.response?.data?.message || 'Unable to prepare the read-only router check', 'error')
  } finally {
    loadingDiagnosticScript.value = false
  }
}

async function markPreparationExecuted() {
  preparationReported.value = true
  await refreshEnrollmentVerification()
  startEnrollmentPolling()
}

async function markRegistrationExecuted() {
  registrationReported.value = true
  await refreshEnrollmentVerification()
  startEnrollmentPolling()
}

async function resumeEnrollmentChecks() {
  await refreshEnrollmentVerification()
  startEnrollmentPolling()
}

async function copyEnrollmentScript(script, step) {
  if (!script) return
  try { await navigator.clipboard.writeText(script); showToast(`${step} script copied`, 'success') }
  catch (e) { showToast('Copy failed; download the .rsc file instead', 'error') }
}

function downloadEnrollmentScript(script, filename) {
  if (!script) return
  const blob = new Blob([script], { type: 'text/plain' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  a.click()
  URL.revokeObjectURL(url)
}

async function recoverPendingScript() {
  if (!activeEnrollment.value?.sessionId) return
  try {
    const result = await adminGet(`/router-provisioning/sessions/${encodeURIComponent(activeEnrollment.value.sessionId)}/pending-script`)
    downloadEnrollmentScript(result.script, 'hotbando-pending-router.rsc')
    showToast('Pending-only script downloaded. Import it on the intended router.', 'success')
  } catch (e) { showToast(e.response?.data?.message || 'Unable to recover pending router script', 'error') }
}

async function closeActiveEnrollment() {
  if (!activeEnrollment.value) return
  if (enrollmentPollingTimer) clearTimeout(enrollmentPollingTimer)
  enrollmentPollingTimer = null
  if (activeEnrollment.value.state === 'issued') {
    try {
      await adminPost(`/router-provisioning/sessions/${encodeURIComponent(activeEnrollment.value.sessionId)}/revoke`, {})
      await loadProvisioningSessions()
    } catch (e) { showToast('Could not revoke the active enrollment; it remains open', 'error'); return }
  }
  activeEnrollment.value = null
  preparationScript.value = ''
  registrationScript.value = ''
  diagnosticScript.value = ''
  enrollmentVerification.value = null
  preparationReported.value = false
  registrationReported.value = false
}

async function revokeProvisioningSession(session) {
  try {
    await adminPost(`/router-provisioning/sessions/${encodeURIComponent(session.session_id)}/revoke`, {})
    await loadProvisioningSessions()
    if (activeEnrollment.value?.sessionId === session.session_id) {
      if (enrollmentPollingTimer) clearTimeout(enrollmentPollingTimer)
      enrollmentPollingTimer = null
      activeEnrollment.value = null
      preparationScript.value = ''
      registrationScript.value = ''
      diagnosticScript.value = ''
    }
    showToast('Enrollment session revoked', 'success')
  } catch (e) { showToast('Unable to revoke provisioning session', 'error') }
}

async function rotateRouterCredentials(router) {
  if (rotatingCredentials.value) return
  rotatingCredentials.value = true
  try {
    const result = await adminPost(`/router-provisioning/routers/${encodeURIComponent(router.router_id)}/rotate`, {})
    rotationRouterId.value = result.routerId
    rotationExpiresAt.value = result.expiresAt
    showToast('Credential refresh staged. The existing router poller will install it automatically.', 'success')
  } catch (e) {
    showToast(e.response?.data?.message || 'Unable to rotate router credentials', 'error')
  } finally { rotatingCredentials.value = false }
}

// ── Fleet management ──
function editRouter(r) {
  form.value = { router_id: r.router_id, router_name: r.router_name, host: r.host, port: r.port || 8728, user: r.user || 'admin', password: '', ssid: r.ssid, location_id: r.location_id }
  editing.value = r
  showForm.value = true
}

function viewRouter(r) {
  // Opening another detail invalidates the previous router's response without
  // allowing it to overwrite the newly selected router's modal state.
  routerStatusRequestId += 1
  detailLoading.value = false
  detailRouter.value = { ...r }
  detailError.value = ''
  checkRouterStatus(detailRouter.value, { notify: false })
}

function routerStatusFailure(error) {
  const data = error?.response?.data || error?.statusData || {}
  const status = data.status || {}
  const httpStatus = error?.response?.status
  if (httpStatus === 401 || httpStatus === 403) {
    return { category: 'admin authorization failed', message: 'Your admin session is not authorized. Sign in again and retry.', diagnosticId: null }
  }
  if (!error?.response && !error?.statusData) {
    return { category: 'application network failure', message: 'HotBando could not be reached; the router was not checked.', diagnosticId: null }
  }

  const categoryByCode = {
    ROUTER_STATUS_AGENT_UNAVAILABLE: 'host agent unavailable',
    ROUTER_STATUS_AGENT_EXECUTION_FAILED: 'host agent execution failed',
    ROUTER_STATUS_AGENT_AUTHENTICATION_FAILED: 'host agent authentication failed',
    ROUTER_STATUS_AGENT_INVALID_RESPONSE: 'invalid host agent response',
    ROUTER_WIREGUARD_IDENTITY_MISMATCH: 'WireGuard identity mismatch',
    ROUTER_WIREGUARD_PEER_NOT_ACTIVE: 'WireGuard peer not ready',
    ROUTER_WIREGUARD_IDENTITY_MISSING: 'WireGuard identity missing',
    ROUTER_API_TIMEOUT: 'connection timeout',
    ROUTER_NETWORK_UNREACHABLE: 'network unreachable',
    ROUTER_CONNECTION_REFUSED: 'connection refused',
    ROUTER_API_AUTHENTICATION_FAILED: 'router authentication failure',
    ROUTER_API_CREDENTIALS_MISSING: 'router credentials missing',
    ROUTER_NOT_FOUND: 'router not found',
    ROUTER_API_INVALID_RESPONSE: 'invalid RouterOS response',
    ROUTER_API_UNAVAILABLE: 'router unavailable'
  }
  const friendlyCategories = {
    agent_unavailable: 'host agent unavailable',
    agent_execution_failed: 'host agent execution failed',
    agent_authentication_failure: 'host agent authentication failed',
    wireguard_peer_not_ready: 'WireGuard peer not ready',
    timeout: 'connection timeout',
    network_unreachable: 'network unreachable',
    connection_refused: 'connection refused',
    authentication_failure: 'router authentication failure',
    credentials_missing: 'router credentials missing',
    router_not_found: 'router not found',
    invalid_response: 'invalid RouterOS response',
    router_unavailable: 'router unavailable'
  }
  const category = friendlyCategories[status.errorCategory || data.category] || categoryByCode[data.code] || 'router unavailable'
  const message = status.error || data.message || error.message || 'RouterOS management API did not respond.'
  return { category, message, diagnosticId: status.errorId || data.error_id || status.requestId || data.requestId || null }
}

async function checkRouterStatus(router = detailRouter.value, { notify = true } = {}) {
  const routerID = router?.router_id
  if (!routerID || detailLoading.value) return
  const requestId = ++routerStatusRequestId
  detailLoading.value = true
  detailError.value = ''
  try {
    const response = await adminGet(`/routers/${encodeURIComponent(routerID)}/status`)
    if (!response?.success || response.status?.managementReachable !== true) {
      const error = new Error(response?.message || 'RouterOS returned no verified telemetry')
      error.statusData = response
      throw error
    }
    const live = response.status
    if (requestId !== routerStatusRequestId || detailRouter.value?.router_id !== routerID) return
    const updatedRouter = {
      ...detailRouter.value,
      apiReachable: true,
      apiCheckCategory: 'reachable',
      apiCheckError: '',
      apiCheckErrorId: '',
      active_users: live.activeUsers,
      cpu_load: live.cpu,
      memory_usage: live.memory,
      live_version: live.version,
      live_model: live.boardName,
      live_checked_at: live.lastChecked || new Date().toISOString()
    }
    detailRouter.value = updatedRouter
    successfulRouterStatusChecks.set(routerID, { lastChecked: updatedRouter.live_checked_at })
    const routerIndex = routers.value.findIndex(item => item.router_id === routerID)
    if (routerIndex >= 0) routers.value[routerIndex] = { ...routers.value[routerIndex], ...updatedRouter }
    if (notify) showToast(`RouterOS management API check succeeded for ${routerID}`, 'success')
  } catch (error) {
    if (requestId === routerStatusRequestId && detailRouter.value?.router_id === routerID) {
      const failure = routerStatusFailure(error)
      detailRouter.value = { ...detailRouter.value, apiReachable: false, apiCheckCategory: failure.category, apiCheckError: failure.message, apiCheckErrorId: failure.diagnosticId || '' }
      detailError.value = failure.message
      const routerIndex = routers.value.findIndex(item => item.router_id === routerID)
      if (routerIndex >= 0) routers.value[routerIndex] = { ...routers.value[routerIndex], apiReachable: false, apiCheckCategory: failure.category, apiCheckError: failure.message, apiCheckErrorId: failure.diagnosticId || '' }
      if (notify) showToast(`RouterOS check failed: ${failure.category} — ${failure.message}`, 'error')
    }
  } finally {
    if (requestId === routerStatusRequestId) detailLoading.value = false
  }
}

function closeDetail() {
  routerStatusRequestId += 1
  detailRouter.value = null
  detailLoading.value = false
  detailError.value = ''
  rotationExpiresAt.value = null
  rotationRouterId.value = ''
}

async function saveRouter() {
  saving.value = true
  try {
    if (editing.value) {
      const payload = { ...form.value }
      if (!payload.password) delete payload.password
      await adminPut('/routers/' + editing.value.id, payload)
      showToast('Router updated')
    } else {
      await adminPost('/routers', form.value)
      showToast('Router added')
    }
    showForm.value = false
    editing.value = null
    await loadRouters()
  } catch (e) {
    showToast(e.response?.data?.error || e.message || 'Failed to save', 'error')
  }
  saving.value = false
}

async function deleteRouter(r) {
  if (!confirm('Delete "' + (r.router_name || r.router_id) + '"?')) return
  try {
    await adminDelete('/routers/' + r.id)
    showToast('Router deleted')
    if (detailRouter.value?.id === r.id) detailRouter.value = null
    await loadRouters()
  } catch (e) { showToast('Delete failed', 'error') }
}

async function connectRouter(r) {
  if (!confirm('Retry provisioning "' + (r.router_name || r.router_id) + '" now? The system also retries automatically on the router’s next authenticated poll.')) return
  try {
    const res = await adminPost('/routers/' + r.router_id + '/connect')
    showToast(res.message || 'Router approved — configuring')
    if (activeEnrollment.value?.sessionId) {
      await refreshEnrollmentVerification()
      startEnrollmentPolling()
    }
    else await loadRouters()
  } catch (e) { showToast(e.response?.data?.message || e.message || 'Connect failed', 'error') }
}

async function applyServerConfig() {
  applyingServer.value = true
  try {
    const r = await adminPost('/mikrotik-setup/apply-server')
    if (!r.success) throw new Error(r.message || 'Host did not confirm WireGuard apply')
    showToast(r.message || 'Applied')
    await loadWGStatus()
  } catch (e) { showToast(e.response?.data?.message || e.message || 'Apply failed', 'error') }
  applyingServer.value = false
}
</script>
