"""Django admin registration for KubePostureNG models."""
from django.contrib import admin

from core.models import (
    CandidateFinding,
    CandidateImage,
    CandidateRelease,
    Cluster,
    EpssScore,
    FeedFetchState,
    Finding,
    FindingAction,
    Image,
    ImportMark,
    IngestQueue,
    IngestToken,
    KevEntry,
    Namespace,
    OsvAdvisory,
    SbomComponent,
    ScanInconsistency,
    Snapshot,
    SupplyChainIoc,
    TrustedIdentity,
    Workload,
    WorkloadAlias,
    WorkloadImageObservation,
    WorkloadSignal,
)
from core.services.snapshot import bracketed_recompute


@admin.register(Workload)
class WorkloadAdmin(admin.ModelAdmin):
    list_display = ("name", "namespace", "kind", "cluster", "deployed", "publicly_exposed")
    list_filter = ("cluster", "kind", "deployed", "publicly_exposed")
    search_fields = ("name", "namespace__name", "cluster__name", "kind")
    list_select_related = ("cluster", "namespace")
    ordering = ("cluster", "namespace", "kind", "name")


@admin.register(WorkloadImageObservation)
class WorkloadImageObservationAdmin(admin.ModelAdmin):
    list_display = ("workload", "container_name", "image", "last_seen_at")
    list_filter = ("workload__cluster", "workload__kind")
    search_fields = (
        "workload__name",
        "workload__namespace__name",
        "workload__cluster__name",
        "container_name",
        "image__ref",
        "image__digest",
    )
    list_select_related = ("workload", "workload__cluster", "workload__namespace", "image")
    ordering = ("workload", "container_name")


@admin.register(Finding)
class FindingAdmin(admin.ModelAdmin):
    list_display = (
        "vuln_id",
        "severity",
        "effective_priority",
        "workload",
        "image",
        "cluster",
        "kev_listed",
        "last_seen",
    )
    list_filter = (
        "cluster",
        "severity",
        "effective_priority",
        "source",
        "category",
        "kev_listed",
    )
    search_fields = (
        "vuln_id",
        "pkg_name",
        "title",
        "workload__name",
        "workload__namespace__name",
        "cluster__name",
        "image__ref",
        "image__digest",
    )
    list_select_related = ("cluster", "workload", "workload__namespace", "image")
    ordering = ("-last_seen",)


@admin.register(IngestToken)
class IngestTokenAdmin(admin.ModelAdmin):
    list_display = ("name", "description", "created_at", "last_used_at", "revoked_at")
    list_filter = ("revoked_at",)
    search_fields = ("name", "description")
    readonly_fields = ("token_hash", "created_at", "last_used_at")
    ordering = ("-created_at",)


@admin.register(Namespace)
class NamespaceAdmin(admin.ModelAdmin):
    list_display = (
        "name",
        "cluster",
        "active",
        "internet_exposed",
        "contains_sensitive_data",
    )
    list_filter = (
        "cluster",
        "active",
        "internet_exposed",
        "contains_sensitive_data",
    )
    search_fields = ("name", "cluster__name")
    list_select_related = ("cluster",)
    ordering = ("cluster", "name")

    def save_model(self, request, obj, form, change):
        # Bracket admin saves with pre/post cluster + namespace Snapshot
        # rows around a priority recompute, so flag flips land visibly
        # on the trend. Skip on initial create — no findings yet.
        if not change:
            super().save_model(request, obj, form, change)
            return

        bracketed_recompute(
            obj.cluster, lambda: super(NamespaceAdmin, self).save_model(request, obj, form, change),
            namespace=obj,
        )


@admin.register(Cluster)
class ClusterAdmin(admin.ModelAdmin):
    list_display = ("name", "environment", "provider", "region", "k8s_version")
    list_filter = ("environment", "provider")
    search_fields = ("name",)
    ordering = ("name",)

    def save_model(self, request, obj, form, change):
        # Bracket admin saves with pre/post cluster-scope Snapshot rows
        # so environment / exposure edits land visibly on the trend
        # chart. Skip on initial create — no findings to count yet.
        if not change:
            super().save_model(request, obj, form, change)
            return

        bracketed_recompute(
            obj, lambda: super(ClusterAdmin, self).save_model(request, obj, form, change),
        )


@admin.register(Snapshot)
class SnapshotAdmin(admin.ModelAdmin):
    list_display = (
        "captured_at",
        "scope_kind",
        "cluster",
        "namespace",
        "workload",
        "total_active",
        "severity_counts",
        "priority_counts",
        "change_kind",
    )
    # No `namespace` here: the sidebar would list every Namespace row.
    list_filter = ("scope_kind", "cluster", "change_kind")
    search_fields = (
        "cluster__name",
        "namespace__name",
        "workload__name",
        "import_id",
    )
    list_select_related = ("cluster", "namespace", "workload")
    ordering = ("-captured_at",)


@admin.register(SbomComponent)
class SbomComponentAdmin(admin.ModelAdmin):
    list_display = (
        "name",
        "version",
        "ecosystem",
        "purl",
        "image",
        "last_seen_at",
    )
    list_filter = ("ecosystem", "component_type")
    search_fields = (
        "name",
        "purl",
        "image__ref",
        "image__digest",
    )
    list_select_related = ("image",)
    ordering = ("name", "version")
    readonly_fields = ("first_seen_at", "last_seen_at", "raw")


@admin.register(SupplyChainIoc)
class SupplyChainIocAdmin(admin.ModelAdmin):
    list_display = (
        "advisory_id",
        "feed_source",
        "purl",
        "severity",
        "published_at",
        "last_seen_at",
    )
    list_filter = ("feed_source", "severity")
    search_fields = ("advisory_id", "purl", "title", "summary")
    ordering = ("-last_seen_at",)
    readonly_fields = ("first_seen_at", "last_seen_at", "raw")


@admin.register(OsvAdvisory)
class OsvAdvisoryAdmin(admin.ModelAdmin):
    list_display = ("osv_id", "ecosystem", "severity", "published_at", "modified_at", "withdrawn_at")
    list_filter = ("ecosystem", "severity")
    search_fields = ("osv_id", "aliases", "summary", "affected__name")
    ordering = ("-modified_at",)
    readonly_fields = ("fetched_at",)


@admin.register(FeedFetchState)
class FeedFetchStateAdmin(admin.ModelAdmin):
    list_display = ("state_key", "last_modified", "etag", "last_success_at")
    search_fields = ("state_key",)
    ordering = ("state_key",)
    readonly_fields = ("last_success_at",)


# Bulk-register the rest with default options.
# FK-heavy models get raw_id_fields: a plain <select> would render every
# Finding / Workload row on the add/change page.


@admin.register(FindingAction)
class FindingActionAdmin(admin.ModelAdmin):
    """Append-only, like the model says: add records the acting user; an
    existing row can only be revoked (set `revoked_at` once), never
    rewritten or deleted."""

    raw_id_fields = ("finding", "image")
    readonly_fields = ("actor", "created_at")

    def get_readonly_fields(self, request, obj=None):
        if obj is None:
            return self.readonly_fields
        fields = [f.name for f in self.model._meta.concrete_fields if f.name != "id"]
        if obj.revoked_at is None:
            fields.remove("revoked_at")
        return fields

    def has_delete_permission(self, request, obj=None):
        return False

    def save_model(self, request, obj, form, change):
        if not change:
            obj.actor = request.user
        super().save_model(request, obj, form, change)


@admin.register(WorkloadSignal)
class WorkloadSignalAdmin(admin.ModelAdmin):
    raw_id_fields = ("workload",)
    list_select_related = ("workload",)


@admin.register(WorkloadAlias)
class WorkloadAliasAdmin(admin.ModelAdmin):
    raw_id_fields = ("cluster", "namespace", "target_workload")


@admin.register(ScanInconsistency)
class ScanInconsistencyAdmin(admin.ModelAdmin):
    raw_id_fields = ("cluster", "workload")


@admin.register(ImportMark)
class ImportMarkAdmin(admin.ModelAdmin):
    raw_id_fields = ("cluster",)
    list_select_related = ("cluster",)


@admin.register(IngestQueue)
class IngestQueueAdmin(admin.ModelAdmin):
    # The changelist's COUNT(*) over the queue table is pointless; the
    # change form never needs the raw payload rendered.
    show_full_result_count = False
    exclude = ("raw_json",)


for _model in (EpssScore, Image, KevEntry):
    admin.site.register(_model)


@admin.register(TrustedIdentity)
class TrustedIdentityAdmin(admin.ModelAdmin):
    """Rows marked `managed` come from deployment values (sync_trusted_identities) and
    are overwritten on the next sync; edit those in the values, not here."""

    list_display = ("name", "scope", "cluster", "issuer", "subject", "may_record", "enabled", "managed",
                    "last_used_at")
    list_filter = ("scope", "enabled", "managed", "may_record")
    search_fields = ("name", "issuer", "subject", "cluster")
    readonly_fields = ("last_used_at", "managed")


class _GateRecordAdmin(admin.ModelAdmin):
    """Written by the gate only: nothing to add by hand."""

    def has_add_permission(self, request):
        return False


@admin.register(CandidateRelease)
class CandidateReleaseAdmin(_GateRecordAdmin):
    list_display = ("name", "version", "kind", "state", "verdict", "break_glass", "evaluated_at")
    list_filter = ("state", "kind", "break_glass")
    search_fields = ("name", "source", "version")
    readonly_fields = [f.name for f in CandidateRelease._meta.fields]


@admin.register(CandidateImage)
class CandidateImageAdmin(_GateRecordAdmin):
    list_display = ("repository", "tag", "release", "context")
    search_fields = ("repository", "tag", "digest")
    exclude = ("packages",)
    readonly_fields = ("release", "repository", "tag", "digest", "context")


@admin.register(CandidateFinding)
class CandidateFindingAdmin(_GateRecordAdmin):
    """A list of its own, paged: one image can hold thousands of findings, too many for an inline."""

    list_display = ("vuln_id", "pkg_name", "image", "severity", "band", "blocking", "origin", "first_seen")
    list_filter = ("blocking", "band", "origin")
    search_fields = ("vuln_id", "pkg_name", "image__repository", "image__release__name")
    list_select_related = ("image",)
    readonly_fields = [f.name for f in CandidateFinding._meta.fields]
