"""Demo agent loop. It sleeps; a real agent would read tasks, call a model and run tools."""
import time

print("demo agent ready: waiting for tasks", flush=True)
while True:
    time.sleep(3600)
