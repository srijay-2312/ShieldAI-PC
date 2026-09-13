import qai_hub as hub

MODEL_ID = "mq2krrzjq"

client = hub.Client()

print("Retrieving uploaded V2 model...")
model = client.get_model(MODEL_ID)

device = hub.Device("Snapdragon X Elite CRD")

input_specs = {
    "input_ids": ((1, 128), "int64"),
    "attention_mask": ((1, 128), "int64"),
}

print("Submitting ShieldAI V2 compile job...")

compile_job = client.submit_compile_job(
    model=model,
    device=device,
    name="ShieldAI-DistilBERT-Phishing-V2",
    input_specs=input_specs,
    options="--target_runtime onnx"
)

print("Compile Job ID:", compile_job.job_id)

print("Waiting for compilation...")

target_model = compile_job.get_target_model()

print("\nCompilation successful.")
print("Target model:", target_model)
print("Model ID:", target_model.model_id)