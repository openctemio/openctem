# Asset Group Stats Recalculation

## Overview

Asset groups maintain cached statistics (`asset_count`, `risk_score`, etc.) that are automatically recalculated when assets change. The open findings are not stored on the group: see [Open findings](#open-findings).

## Scenarios

| Scenario | Trigger |
|----------|---------|
| Create group with assets | `AssetGroupService.CreateAssetGroup` |
| Add assets to group | `AssetGroupService.AddAssetsToGroup` |
| Remove assets from group | `AssetGroupService.RemoveAssetsFromGroup` |
| Update asset | `AssetService.UpdateAsset` |
| Delete asset | `AssetService.DeleteAsset` |

## Architecture

```mermaid
graph TD
    A[AssetService] -->|UpdateAsset| B[recalculateAffectedGroups]
    A -->|DeleteAsset| B
    B -->|GetGroupIDsByAssetID| C[AssetGroupRepository]
    B -->|RecalculateCounts| C
    C -->|UPDATE| D[(PostgreSQL)]

    E[AssetGroupService] -->|AddAssets/RemoveAssets| F[RecalculateCounts]
    F -->|UPDATE| D
```

## Flow: Remove Assets from Group

```mermaid
sequenceDiagram
    participant UI as Frontend
    participant API as AssetGroupHandler
    participant SVC as AssetGroupService
    participant DB as PostgreSQL

    UI->>API: POST /asset-groups/{id}/assets/remove
    API->>SVC: RemoveAssetsFromGroup(groupID, assetIDs)
    SVC->>DB: DELETE FROM asset_group_members
    SVC->>DB: RecalculateCounts(groupID)
    Note over DB: UPDATE asset_groups SET<br/>asset_count, risk_score, ...
    SVC-->>API: nil (success)
    API->>SVC: GetAssetGroup(groupID)
    SVC-->>API: Updated AssetGroup
    API-->>UI: AssetGroupResponse (with new counts)
```

## Flow: Update Asset

```mermaid
sequenceDiagram
    participant UI as Frontend
    participant API as AssetHandler
    participant SVC as AssetService
    participant REPO as AssetGroupRepository
    participant DB as PostgreSQL

    UI->>API: PATCH /assets/{id}
    API->>SVC: UpdateAsset(assetID, input)
    SVC->>DB: UPDATE assets
    SVC->>SVC: recalculateAffectedGroups(assetID)
    SVC->>REPO: GetGroupIDsByAssetID(assetID)
    REPO-->>SVC: []groupIDs
    loop For each groupID
        SVC->>REPO: RecalculateCounts(groupID)
        REPO->>DB: UPDATE asset_groups SET ...
    end
    SVC-->>API: Updated Asset
    API-->>UI: AssetResponse
```

## Implementation Details

### Key Components

- **`AssetGroupRepository.RecalculateCounts`**: Updates all cached stats using SQL aggregations
- **`AssetGroupRepository.GetGroupIDsByAssetID`**: Finds groups containing a specific asset
- **`AssetService.recalculateAffectedGroups`**: Helper that triggers recalculation for all affected groups

### Cached Fields

```sql
asset_count        -- Total assets in group
domain_count       -- Assets of type 'domain'
website_count      -- Assets of type 'website'
service_count      -- Assets of type 'api' or 'service'
repository_count   -- Assets of type 'repository'
cloud_count        -- Assets of type 'cloud' or 'container'
credential_count   -- Assets of type 'credential'
risk_score         -- MAX(asset.risk_score) of the members, 0 without one
```

## Risk score

A group's risk score is the highest risk score of its members, so one risky
asset shows on the group however many quiet ones are in it. A group without
members scores 0.

The stored figure follows the members: a membership change or an asset edit
recalculates the group, and the asset rescoring worker refreshes the groups of
every asset it rescores. Its periodic reconcile visits every organization, so
stored figures correct themselves without anybody editing a group. A reader
with a restricted data scope gets the highest score of the members they can
see.

## Open findings

`finding_count` is the open findings of the group's members that the reader may
see. It is read from the dashboard facts per asset (`dash_asset_state`, see
[dashboards.md](dashboards.md)), so a group shows the number the dashboards
show for the same assets:

- compliance results are not counted, findings linked as the same issue count
  once, and findings of assets marked out of scope are apart;
- a finding held for checking is not counted until it is released;
- members, deleted assets, the data scope and the finding visibility of the
  reader are read live, so a change there shows at once.

The facts follow finding changes within about 30 seconds. When a change waits
for more than 2 minutes, `GET /asset-groups/stats` returns `findings_as_of` and
the header of the Findings column says when. An organization whose facts were
never built gets a live count.

The list, its totals, the "has findings" filter and the page of one group use
the same source (`groupReadSource`).
