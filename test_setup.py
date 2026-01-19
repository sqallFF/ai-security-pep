"""Test that setup is working"""

import sys
import boto3

print("Python version:", sys.version)
print("Python executable:", sys.executable)

# Test AWS credentials
try:
    sts = boto3.client('sts')
    identity = sts.get_caller_identity()
    print("✅ AWS credentials working")
    print(f"   Account: {identity['Account']}")
    print(f"   User: {identity['Arn']}")
except Exception as e:
    print("❌ AWS credentials failed:", e)
    sys.exit(1)

print("\n✅ Setup complete! Ready to build.")