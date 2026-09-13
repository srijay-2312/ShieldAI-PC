import qai_hub as hub

MODEL_ID = "mqkz96gxq"

client = hub.Client()

print("Retrieving compiled V2 model...")
model = client.get_model(MODEL_ID)

device = hub.Device("Snapdragon X Elite CRD")

print("Submitting Snapdragon X Elite V2 profile job...")

profile_job = client.submit_profile_job(
    model=model,
    device=device,
    name="ShieldAI-DistilBERT-Phishing-V2-Profile"
)

print("Profile Job ID:", profile_job.job_id)

print("\nWaiting for profiling to complete...")

details = profile_job.download_profile()

print("\nProfiling completed.")
print(details)