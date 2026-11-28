#!/usr/bin/env bash
# One-time setup so .github/workflows/deploy-gcp.yml can deploy to Cloud Run without a stored key.
#
# Creates a Workload Identity Federation pool and provider that trust GitHub Actions tokens only
# from JoeShook/UdapEd running in its "production" environment, and a deploy service account that
# those tokens can act as. Run it once, signed in to gcloud as a project owner. It is safe to
# re-run: steps whose resource already exists report that and carry on.
#
# Afterwards set the two repository variables it prints (Settings > Secrets and variables >
# Actions > Variables), or let the last step set them with the gh CLI.

set -uo pipefail

PROJECT="${PROJECT:-udap-idp}"
REPO="${REPO:-JoeShook/UdapEd}"
POOL="${POOL:-github}"
PROVIDER="${PROVIDER:-udaped}"
SA_NAME="${SA_NAME:-github-udaped-deploy}"
SA="$SA_NAME@$PROJECT.iam.gserviceaccount.com"

PROJECT_NUMBER=$(gcloud projects describe "$PROJECT" --format='value(projectNumber)') || exit 1

gcloud services enable iamcredentials.googleapis.com sts.googleapis.com --project "$PROJECT"

gcloud iam workload-identity-pools create "$POOL" \
  --project "$PROJECT" --location global --display-name "GitHub Actions"

gcloud iam workload-identity-pools providers create-oidc "$PROVIDER" \
  --project "$PROJECT" --location global --workload-identity-pool "$POOL" \
  --display-name "UdapEd deploys" \
  --issuer-uri "https://token.actions.githubusercontent.com" \
  --attribute-mapping "google.subject=assertion.sub,attribute.repository=assertion.repository,attribute.environment=assertion.environment" \
  --attribute-condition "assertion.repository == '$REPO' && assertion.environment == 'production'"

gcloud iam service-accounts create "$SA_NAME" \
  --project "$PROJECT" --display-name "GitHub Actions: deploy UdapEd"

# Tokens from the repo (already narrowed to the production environment above) may act as the deploy account.
gcloud iam service-accounts add-iam-policy-binding "$SA" --project "$PROJECT" \
  --role roles/iam.workloadIdentityUser \
  --member "principalSet://iam.googleapis.com/projects/$PROJECT_NUMBER/locations/global/workloadIdentityPools/$POOL/attribute.repository/$REPO"

# Start builds, read the service and stream build logs (cloudbuild.yaml logs to Cloud Logging). Not roles/viewer:
# project viewers can read every object in the project's buckets, private keys included.
for role in roles/cloudbuild.builds.editor roles/run.viewer roles/logging.viewer roles/serviceusage.serviceUsageConsumer; do
  gcloud projects add-iam-policy-binding "$PROJECT" --member "serviceAccount:$SA" --role "$role" --condition None >/dev/null \
    && echo "Granted $role"
done

# gcloud builds submit uploads the source to the project's Cloud Build bucket.
gcloud storage buckets add-iam-policy-binding "gs://${PROJECT}_cloudbuild" \
  --member "serviceAccount:$SA" --role roles/storage.objectAdmin >/dev/null \
  && echo "Granted objectAdmin on gs://${PROJECT}_cloudbuild"
gcloud storage buckets add-iam-policy-binding "gs://${PROJECT}_cloudbuild" \
  --member "serviceAccount:$SA" --role roles/storage.legacyBucketReader >/dev/null \
  && echo "Granted legacyBucketReader on gs://${PROJECT}_cloudbuild"

# Before uploading, gcloud builds submit confirms the staging bucket belongs to the project by listing the project's
# buckets. Without roles/viewer that needs its own role: bucket names and settings only, no object access.
gcloud iam roles create udapedBuildSubmitter --project "$PROJECT" \
  --title "Submit UdapEd Cloud Builds (bucket lookup)" \
  --permissions storage.buckets.list,storage.buckets.get --quiet
gcloud projects add-iam-policy-binding "$PROJECT" --member "serviceAccount:$SA" \
  --role "projects/$PROJECT/roles/udapedBuildSubmitter" --condition None >/dev/null \
  && echo "Granted the bucket lookup role"

# Clear the Cloud CDN cache for udaped.fhirlabs.net after a deploy: a custom role with just that permission.
gcloud iam roles create udapedCdnInvalidator --project "$PROJECT" \
  --title "Invalidate UdapEd CDN cache" \
  --permissions compute.urlMaps.invalidateCache,compute.globalOperations.get
gcloud projects add-iam-policy-binding "$PROJECT" --member "serviceAccount:$SA" \
  --role "projects/$PROJECT/roles/udapedCdnInvalidator" --condition None >/dev/null \
  && echo "Granted CDN cache invalidation"

# The GitHub build job pushes the tested image and the deploy job points the service at it:
# push to the image repository, deploy revisions of this one service, run them as the service's runtime
# account, and attach them to the service's Direct VPC subnet.
RUNTIME_SA=$(gcloud run services describe fhirlabs-udaped --region us-west1 --project "$PROJECT" \
  --format='value(spec.template.spec.serviceAccountName)')
gcloud artifacts repositories add-iam-policy-binding cloud-run-source-deploy --location us-west1 --project "$PROJECT" \
  --member "serviceAccount:$SA" --role roles/artifactregistry.writer >/dev/null \
  && echo "Granted image push to cloud-run-source-deploy"
gcloud run services add-iam-policy-binding fhirlabs-udaped --region us-west1 --project "$PROJECT" \
  --member "serviceAccount:$SA" --role roles/run.developer >/dev/null \
  && echo "Granted deploys of fhirlabs-udaped"
gcloud iam service-accounts add-iam-policy-binding "$RUNTIME_SA" --project "$PROJECT" \
  --member "serviceAccount:$SA" --role roles/iam.serviceAccountUser >/dev/null \
  && echo "Deploy account may run revisions as $RUNTIME_SA"
gcloud compute networks subnets add-iam-policy-binding udaped-direct --region us-west1 --project "$PROJECT" \
  --member "serviceAccount:$SA" --role roles/compute.networkUser >/dev/null \
  && echo "Granted use of the udaped-direct subnet"

# The pre-packaged client certificates (private keys, not in git) live in their own bucket, which holds
# nothing else; the build job copies them into the image's last layer.
gcloud storage buckets create gs://udap-idp-udaped-certs --project "$PROJECT" --location us-west1 \
  --uniform-bucket-level-access --public-access-prevention
gcloud storage buckets add-iam-policy-binding gs://udap-idp-udaped-certs \
  --member "serviceAccount:$SA" --role roles/storage.objectViewer >/dev/null \
  && echo "Granted read of gs://udap-idp-udaped-certs (upload the six certificates there)"

# The build itself runs as Cloud Build's service account (which already deploys today); the deploy
# account must be allowed to start builds that run as it.
BUILD_SA=$(gcloud builds get-default-service-account --project "$PROJECT" --format='value(serviceAccountEmail)')
BUILD_SA="${BUILD_SA##*/}"
if [[ "$BUILD_SA" == *@cloudbuild.gserviceaccount.com ]]; then
  # The legacy Cloud Build account is Google-managed and lives outside the project; using it needs no grant.
  echo "Builds run as the legacy Cloud Build account ($BUILD_SA); nothing to grant"
else
  gcloud iam service-accounts add-iam-policy-binding "$BUILD_SA" --project "$PROJECT" \
    --member "serviceAccount:$SA" --role roles/iam.serviceAccountUser >/dev/null \
    && echo "Deploy account may run builds as $BUILD_SA"
fi

WIF_PROVIDER="projects/$PROJECT_NUMBER/locations/global/workloadIdentityPools/$POOL/providers/$PROVIDER"
echo
echo "Repository variables for $REPO:"
echo "  GCP_WIF_PROVIDER=$WIF_PROVIDER"
echo "  GCP_DEPLOY_SA=$SA"
echo
echo "Or with the gh CLI:"
echo "  gh variable set GCP_WIF_PROVIDER --repo $REPO --body \"$WIF_PROVIDER\""
echo "  gh variable set GCP_DEPLOY_SA --repo $REPO --body \"$SA\""
