<script lang="ts">
  import { onMount, tick } from "svelte";
  import Card from "../../lib/ui/Card.svelte";
  import Skeleton from "../../lib/ui/Skeleton.svelte";
  import ConfirmDialog from "../../lib/ui/ConfirmDialog.svelte";
  import ConfirmStep from "../ConfirmStep.svelte";
  import CardEditor from "./CardEditor.svelte";
  import Maintenance from "./Maintenance.svelte";
  import Tabs from "../../lib/ui/Tabs.svelte";
  import RecordedFacts from "./RecordedFacts.svelte";
  import RecordedDeadline from "./RecordedDeadline.svelte";
  import KeyInspection from "./KeyInspection.svelte";
  import VerifyAccess from "./VerifyAccess.svelte";
  import ServiceKey from "./ServiceKey.svelte";
  import type { ServiceDraftAction, ServiceDraft } from "./service-key-data";
  import type { CandidateDraft, CandidateAction } from "./candidate-data";
  import RecordedTopology from "./RecordedTopology.svelte";
  import type { TextKey } from "../../i18n/ru";
  import {
    detailCard,
    endpointRevision,
    recordedFacts,
    matchesFactsObservation,
    type FactsObservation,
  } from "./detail-data";

  import { api, APIError } from "../../lib/api";
  import { tr, displayTime, type Phase, type PageData } from "../identity/model";
  import type { Me } from "../types";
  import {
    groupName,
    statusText,
    issue,
    routeID,
    type Group,
    type Server,
  } from "./model";
  let { id, me }: { id: string; me: Me } = $props();
  let item = $state<Server>(),
    groups = $state<Group[]>([]),
    gPhase = $state<Phase>("loading"),
    phase = $state<Phase>("loading"),
    problem = $state(""),
    edit = $state(false),
    remove = $state(false),
    busy = $state(false),
    failure = $state(""),
    step = $state(false),
    notice = $state(""),
    fresh = $state(""),
    verifyHeading = $state<HTMLElement>(),
    forgetButton = $state<HTMLButtonElement>(),
    detailRegion = $state<HTMLElement>();
  let staleReason = $state<"keyStale" | "pinProofChanged">("keyStale");
  let accessIssue = $state<TextKey | null>(null);
  let serviceNotice = $state<TextKey | null>(null),
    serviceInitial = $state<ServiceDraft | null>(null),
    candidateInitial = $state<CandidateDraft | null>(null),
    candidateNotice = $state<TextKey | null>(null),
    serviceRefreshEpoch = $state(0);
  let statusRefreshFailed = $state(false);
  let factsNotice = $state(false),
    factsIssue = $state(false);
  let activeTab = $state("overview"),
    maintenancePending = $state(false);
  let gen = 0,
    gGen = 0;
  let admin = $derived(me.user.role === "admin" && item?.inventory_only === true),
    operator = $derived(
      (me.user.role === "operator" || me.user.role === "admin") &&
        item?.inventory_only === true,
    );
  let mayInspect = $derived(
    admin &&
      me.needs_enrollment === false &&
      me.user.must_change_password === false &&
      (me.user.auth_source === "local" || me.user.auth_source === "oidc"),
  );
  let mayVerify = $derived(
    mayInspect &&
      location.protocol === "https:" &&
      window.isSecureContext &&
      !!item?.host_key?.fingerprint &&
      !!endpointRevision(item?.endpoint_revision),
  );
  let mayFacts = $derived(
    mayVerify &&
      item?.facts_available === true &&
      item.status !== "host_key_mismatch" &&
      !factsIssue,
  );
  let mayService = $derived(
    mayInspect &&
      !!item?.host_key?.fingerprint &&
      !!endpointRevision(item?.endpoint_revision),
  );
  let tabs = $derived([
    { id: "overview", label: tr("overview"), disabled: maintenancePending },
    { id: "facts", label: tr("factsTab"), disabled: maintenancePending },
    { id: "maintenance", label: tr("maintTab") },
    ...(mayInspect
      ? [{ id: "key", label: tr("keyTab"), disabled: maintenancePending }]
      : []),
    ...(mayVerify
      ? [{ id: "access", label: tr("accessTab"), disabled: maintenancePending }]
      : []),
    ...(mayService
      ? [{ id: "service", label: tr("serviceTab"), disabled: maintenancePending }]
      : []),
  ]);
  let visibleTab = $derived(
    tabs.some((t) => t.id === activeTab) ? activeTab : "overview",
  );
  function selectTab(next: string) {
    if (
      maintenancePending ||
      next === visibleTab ||
      !tabs.some((t) => t.id === next)
    )
      return;
    step = false;
    failure = "";
    activeTab = next;
    if (next !== "service") {
      serviceNotice = null;
      serviceInitial = null;
      candidateInitial = null;
      candidateNotice = null;
    }
    if (next !== "facts") factsNotice = false;
  }
  function snapshot(v: Server) {
    if (v.id !== id) return;
    // Invalidate any older pending detail read. A narrow metadata write never
    // reconstructs a timed observation or a previous trust snapshot.
    ++gen;
    factsNotice = false;
    serviceInitial = null;
    candidateInitial = null;
    candidateNotice = null;
    item = detailCard(v, item?.recorded_facts, item?.recorded_facts_at);
    phase = "ready";
  }
  async function load() {
    const rev = ++gen;
    phase = "loading";
    statusRefreshFailed = false;
    factsNotice = false;
    serviceInitial = null;
    candidateInitial = null;
    candidateNotice = null;
    try {
      const v = await api<Server>("/servers/" + id);
      if (rev !== gen) return;
      if (!v || v.id !== id) throw Error();
      item = detailCard(v);
      staleReason = "keyStale";
      accessIssue = null;
      factsIssue = false;
      phase = "ready";
    } catch (e) {
      if (rev === gen) {
        problem = issue(e).text;
        phase = "failed";
      }
    }
  }
  async function focusCard() {
    await tick();
    detailRegion
      ?.querySelector<HTMLButtonElement>(
        '[role="tab"][aria-selected="true"], [data-card-retry]',
      )
      ?.focus();
  }
  async function refreshCard() {
    await load();
    await focusCard();
  }
  // Reload only the saved card; keep the completed verification result visible.
  // Never start a new SSH attempt or keep any credential for this local read.
  async function refreshObservation(serverID: string, shown: string) {
    if (
      item?.id !== serverID ||
      endpointRevision(item.endpoint_revision) !== shown
    )
      return;
    const rev = ++gen;
    statusRefreshFailed = false;
    try {
      const v = await api<Server>("/servers/" + serverID);
      if (
        rev !== gen ||
        item?.id !== serverID ||
        endpointRevision(item.endpoint_revision) !== shown
      )
        return;
      if (!v || v.id !== serverID) throw Error();
      serviceInitial = null;
      candidateInitial = null;
      candidateNotice = null;
      // Even an unchanged card revision does not prove that the owner policy
      // or session-scoped promotion permission survived this explicit refresh.
      serviceRefreshEpoch++;
      item = detailCard(v);
    } catch {
      if (
        rev === gen &&
        item?.id === serverID &&
        endpointRevision(item.endpoint_revision) === shown
      ) {
        statusRefreshFailed = true;
        serviceInitial = null;
        candidateInitial = null;
        candidateNotice = null;
        serviceRefreshEpoch++;
      }
    }
  }
  async function refreshFacts(
    serverID: string,
    shown: string,
    result: FactsObservation,
  ) {
    if (
      item?.id !== serverID ||
      endpointRevision(item.endpoint_revision) !== shown
    )
      return;
    activeTab = "facts";
    const previousPin = item.host_key ? { ...item.host_key } : undefined;
    const expectedGen = gen + 1;
    await load();
    if (gen !== expectedGen) return;
    if (phase === "ready" && item) {
      if (matchesFactsObservation(item, result, shown, previousPin))
        factsNotice = true;
      else factsIssue = true;
    } else if (phase === "failed") problem = tr("factsRefreshUnconfirmed");
    await focusCard();
  }
  function invalidateEndpoint(
    serverID: string,
    shown: string,
    reason: "keyStale" | "pinProofChanged" = "keyStale",
  ) {
    if (
      item?.id !== serverID ||
      endpointRevision(item.endpoint_revision) !== shown
    )
      return;
    item = {
      ...item,
      endpoint_revision: "",
      host_key: undefined,
      last_access_check: undefined,
      recorded_facts: recordedFacts(undefined),
      recorded_facts_at: undefined,
      facts_available: undefined,
    };
    staleReason = reason;
    void focusCard();
  }
  function invalidateAccess(serverID: string, shown: string, reason: TextKey) {
    if (
      item?.id !== serverID ||
      endpointRevision(item.endpoint_revision) !== shown
    )
      return;
    accessIssue = reason;
    activeTab = "overview";
    invalidateEndpoint(serverID, shown);
  }
  function invalidateFacts(serverID: string, shown: string, reason: TextKey) {
    if (
      item?.id !== serverID ||
      endpointRevision(item.endpoint_revision) !== shown
    )
      return;
    factsNotice = false;
    factsIssue = false;
    invalidateAccess(serverID, shown, reason);
  }
  async function serviceChanged(action: ServiceDraftAction) {
    activeTab = "service";
    serviceNotice = action === "issue" ? "serviceCreated" : "serviceDiscarded";
    await refreshCard();
  }
  function serviceProofCompleted(
    serverID: string,
    shown: string,
    card: Server,
    value: ServiceDraft,
  ) {
    if (
      item?.id !== serverID ||
      endpointRevision(item.endpoint_revision) !== shown ||
      activeTab !== "service"
    )
      return;
    snapshot(card);
    serviceNotice = null;
    serviceInitial = value;
    void focusCard();
  }
  function serviceCandidateCompleted(
    serverID: string,
    shown: string,
    card: Server,
    newCurrent: ServiceDraft,
    newCandidate: CandidateDraft,
    action: CandidateAction,
  ) {
    if (
      item?.id !== serverID ||
      endpointRevision(item.endpoint_revision) !== shown ||
      activeTab !== "service"
    )
      return;
    snapshot(card);
    serviceNotice = null;
    serviceInitial = newCurrent;
    candidateInitial = newCandidate;
    candidateNotice =
      action === "issue"
        ? "candidateCreated"
        : action === "discard"
          ? "candidateDiscarded"
          : action === "verify"
            ? "candidateProofSaved"
            : "candidatePromoted";
    void focusCard();
  }
  function invalidateService(serverID: string, shown: string, reason: TextKey) {
    if (
      item?.id !== serverID ||
      endpointRevision(item.endpoint_revision) !== shown
    )
      return;
    serviceNotice = null;
    serviceInitial = null;
    candidateInitial = null;
    candidateNotice = null;
    invalidateAccess(serverID, shown, reason);
  }
  async function loadGroups() {
    const rev = ++gGen;
    gPhase = "loading";
    try {
      const g = await api<PageData<Group>>("/groups");
      if (rev !== gGen) return;
      if (
        !g ||
        !Array.isArray(g.items) ||
        g.items.some((x) => !routeID("/servers/" + x.id))
      )
        throw Error();
      groups = g.items;
      gPhase = "ready";
    } catch {
      if (rev === gGen) gPhase = "failed";
    }
  }
  onMount(() => {
    fresh = me.step_up_until;
    void load();
    void loadGroups();
    return () => {
      gen++;
      gGen++;
    };
  });
  function edited(v: Server) {
    snapshot(v);
    edit = false;
    notice = tr("invChanged");
  }
  async function startForget() {
    if (!admin) return;
    failure = "";
    notice = "";
    if (Date.parse(fresh) > Date.now()) {
      step = false;
      remove = true;
    } else {
      step = true;
      await tick();
      verifyHeading?.focus();
    }
  }
  async function refreshIdentity() {
    fresh = "";
    const s = await api<Me>("/auth/me");
    if (
      !s ||
      s.user.id !== me.user.id ||
      s.user.role !== "admin" ||
      s.needs_enrollment !== false ||
      s.user.must_change_password !== false ||
      !(Date.parse(s.step_up_until) > Date.now())
    )
      throw Error();
    fresh = s.step_up_until;
  }
  async function confirmed() {
    try {
      await refreshIdentity();
      step = false;
      await tick();
      forgetButton?.focus();
    } catch (e) {
      failure = issue(e).text;
    }
  }
  async function forget() {
    if (!item || !admin || busy) return;
    busy = true;
    failure = "";
    try {
      await api("/servers/" + id, {
        method: "DELETE",
        body: { mode: "forget", confirm_name: item.name },
      });
      location.assign("/servers");
    } catch (e) {
      if (e instanceof APIError && e.detail.error.code === "step_up_required") {
        remove = false;
        fresh = "";
        step = true;
        await tick();
        verifyHeading?.focus();
      } else failure = issue(e).text;
    } finally {
      busy = false;
    }
  }
</script>
<a class="identity-link" href="/servers">{tr('invBack')}</a>
<div class="identity-stack" bind:this={detailRegion}>
{#if phase==='loading'}<Card title={tr('invRecord')} busy={true}><Skeleton label={tr('invCardLoading')}/></Card>
{:else if phase==='failed'||!item}<Card title={tr('invRecord')}><p role="alert">{problem}</p><button class="secondary" data-card-retry onclick={()=>void refreshCard()}>{tr('invCardRetry')}</button></Card>
{:else}
  {const card = $derived(item)}
  <div class="catalog-card-heading">
    <h2>{card.name}</h2><p class="inventory-state">{statusText(card.status,!card.inventory_only)}</p>
    <p>{tr(card.status==='host_key_mismatch'?'invMismatchHint':card.status==='offline'?'invOfflineHint':card.inventory_only?'invStatusHint':'invStoredHint')}</p>
    {#if card.inventory_only!==true}<p>{tr('invReadonly')}</p>{:else}
      {#if card.last_access_check}<dl class="identity-facts"><div><dt>{tr('invAccessHistory')}</dt><dd>{tr(card.last_access_check.state==='verified'?'invAccessVerified':'invAccessUnconfirmed')} <time datetime={card.last_access_check.at} title={card.last_access_check.at}>{displayTime(card.last_access_check.at,me.user.locale,me.user.timezone)}</time></dd></div></dl><p>{tr('invAccessHistoryHint')}</p>{/if}
      {#if statusRefreshFailed}<p role="status">{tr('invRefreshStatusFailed')}</p>{/if}
      <button type="button" class="secondary" onclick={()=>void refreshObservation(card.id, endpointRevision(card.endpoint_revision))}>{tr('invRefreshStatus')}</button>
    {/if}
  </div>
  <div class="catalog-tabs"><Tabs label={tr('cardSections')} items={tabs} active={visibleTab} onchange={selectTab}>
    {#snippet panel(section)}
      {#if section==='overview'}<div class="identity-stack">
        <Card title={tr('invRecord')}><dl class="identity-facts">
          <div><dt>{tr('invHost')}</dt><dd><code>{card.host}</code></dd></div><div><dt>{tr('invPort')}</dt><dd>{card.port}</dd></div>
          <div><dt>{tr('invGroup')}</dt><dd>{groupName(card.group_id,groups)}</dd></div><div><dt>{tr('invCountry')}</dt><dd>{card.country||tr('invNoCountry')}</dd></div>
          <div><dt>{tr('invTags')}</dt><dd>{card.tags.join(', ')||tr('invNoTags')}</dd></div><div class="identity-wide"><dt>{tr('invDescription')}</dt><dd>{card.description||tr('notProvided')}</dd></div></dl>
          {#if gPhase==='failed'}<p role="alert">{tr('invRefsFailed')}</p><button class="secondary" onclick={()=>void loadGroups()}>{tr('invRefRetry')}</button>{:else if gPhase==='loading'}<p role="status">{tr('invGroupLoad')}</p>{/if}
          {#if admin}{#if accessIssue}<p role="alert">{tr(accessIssue)}</p>{/if}{#if !card.host_key}<p>{tr('pinLockUnknown')}</p><button type="button" class="secondary" onclick={()=>void refreshCard()}>{tr('keyRefreshCard')}</button>{/if}<button type="button" class="secondary" disabled={gPhase!=='ready'} onclick={()=>{edit=true;notice=''}}>{tr('invEdit')}</button>{/if}{#if notice}<p role="status">{notice}</p>{/if}
        </Card>
        {#if admin}<Card title={tr('invForgetArea')}><p>{tr('invForgetHelp')}</p><button type="button" class="danger-outline" bind:this={forgetButton} onclick={()=>void startForget()}>{tr('invForget')}</button>
          {#if step}<p tabindex="-1" bind:this={verifyHeading}>{tr('invVerifyFirst')}</p>{#if failure}<p role="alert">{failure}</p>{/if}<ConfirmStep {me} onconfirmed={confirmed}/>{/if}</Card>
          <CardEditor open={edit} item={card} {groups} oncancel={()=>edit=false} onsave={edited}/>
          {#if !step}<ConfirmDialog open={remove} title={tr('invForget')} description={tr('invForgetHelp')} phrase={card.name} inputLabel={tr('invForgetPhrase')} confirmLabel={tr('invForget')} cancelLabel={tr('cancel')} {busy} failure={failure} oncancel={()=>remove=false} onconfirm={()=>void forget()}/>{/if}
        {/if}</div>
      {:else if section==='facts'}<div class="identity-stack">{#if factsNotice}<p role="status">{tr('factsUpdated')}</p>{/if}{#if factsIssue}<p role="alert">{tr('factsRefreshUnconfirmed')}</p><button type="button" class="secondary" onclick={()=>void refreshCard()}>{tr('keyRefreshCard')}</button>{/if}<RecordedFacts value={card.recorded_facts} at={card.recorded_facts_at} locale={me.user.locale} zone={me.user.timezone}/>
      {#if mayFacts}{#key card.id+':'+endpointRevision(card.endpoint_revision)+':'+card.host_key?.fingerprint}<VerifyAccess purpose="facts" item={card} {me} {fresh} invalidate={()=>fresh=''} renew={refreshIdentity} stale={invalidateFacts} observed={refreshObservation} factsObserved={refreshFacts} begun={()=>factsNotice=false}/>{/key}
      {:else if card.facts_available===true&&mayInspect&&(location.protocol!=='https:'||!window.isSecureContext)}<p>{tr('factsTLS')}</p>{/if}<RecordedTopology value={card.jump_topology}/></div>
      {:else if section==='maintenance'}<div class="identity-stack"><RecordedDeadline until={card.maintenance_until} locale={me.user.locale} zone={me.user.timezone} readOnly={!operator}/>
          {#if operator}<Maintenance item={card} changed={snapshot} onbusy={v=>maintenancePending=v}/>{/if}</div>
      {:else if section==='key'&&mayInspect}{#key card.id+':'+endpointRevision(card.endpoint_revision)+':'+card.host+':'+card.port}<KeyInspection item={card} {me} {fresh} invalidate={()=>fresh=''} renew={refreshIdentity} stale={invalidateEndpoint} refresh={refreshCard} {staleReason}/>{/key}
      {:else if section==='access'&&mayVerify}{#key card.id+':'+endpointRevision(card.endpoint_revision)+':'+card.host_key?.fingerprint}<VerifyAccess item={card} {me} {fresh} invalidate={()=>fresh=''} renew={refreshIdentity} stale={invalidateAccess} observed={refreshObservation}/>{/key}
      {:else if section==='service'&&mayService}{#key card.id+':'+endpointRevision(card.endpoint_revision)+':'+card.host_key?.fingerprint+':'+card.host_key?.key_type+':'+card.host_key?.pinned_at+':'+card.status+':'+serviceRefreshEpoch}<ServiceKey item={card} {me} {fresh} notice={serviceNotice} initialDraft={serviceInitial} initialCandidate={candidateInitial} {candidateNotice} invalidate={()=>fresh=''} renew={refreshIdentity} refresh={refreshCard} changed={serviceChanged} proofCompleted={serviceProofCompleted} candidateCompleted={serviceCandidateCompleted} stale={invalidateService}/>{/key}
      {/if}
    {/snippet}
  </Tabs></div>
{/if}
</div>
