#!/bin/bash


python3 -m venv pysa/tutorial
source pysa/tutorial/bin/activate
pip3 install pyre-check fb-sapp django-stubs
deactivate

echo "finish"