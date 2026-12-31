FROM ghcr.io/dfir-iris/iriswebapp_app:v2.4.29

COPY patch_post_init.py /tmp/patch_post_init.py
RUN python3 /tmp/patch_post_init.py && rm /tmp/patch_post_init.py
